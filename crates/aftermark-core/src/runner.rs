//! Runs a program between two looks at the PC.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList, QueryInformationJobObject,
};
use windows::Win32::System::Threading::{CREATE_SUSPENDED, GetExitCodeProcess, GetProcessId, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

use crate::activity::{Activity, Watcher, processes};
use crate::places::Places;
use crate::scan::Scanner;
use crate::{Receipt, diff, signature, store, system};

const POLL: Duration = Duration::from_millis(50);
const ERROR_ELEVATION_REQUIRED: i32 = 740;
const ERROR_CANCELLED: i32 = 1223;

pub struct Request {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub title: Option<String>,
    pub folder: Option<PathBuf>,
    pub places: Places,
    /// How long to keep waiting for child processes once the program itself has exited.
    pub child_grace: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    LookingBefore,
    Running,
    /// The program exited but left processes behind.
    WaitingForChildren,
    LookingAfter,
}

/// Lets another thread end the wait. The program itself is left running.
#[derive(Clone, Default)]
pub struct Control(Arc<AtomicBool>);

impl Control {
    pub fn finish(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn finished(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

struct Outcome {
    activity: Activity,
    exit_code: Option<i32>,
    children_followed: bool,
    stopped_early: bool,
}

/// Runs the program and saves a receipt. Nothing is saved when the program cannot start.
pub fn run(request: &Request, control: &Control, mut on_phase: impl FnMut(Phase)) -> Result<Receipt> {
    let (program, args) = resolve(&request.program, &request.args)?;

    on_phase(Phase::LookingBefore);
    let scanner = Scanner::new(&request.places);
    let (files_before, system_before) = rayon::join(|| scanner.scan(), system::read);

    on_phase(Phase::Running);
    let started = chrono::Local::now();
    let clock = Instant::now();
    let outcome = execute(&program, &args, request, control, &mut on_phase)?;
    let duration_ms = clock.elapsed().as_millis() as u64;

    on_phase(Phase::LookingAfter);
    let (files_after, system_after) = rayon::join(|| scanner.scan(), system::read);
    let files = diff::compare(&request.places, &scanner, &files_before, &files_after);

    // For an .msi the program is msiexec, but the package is what needs a signature.
    let checked = which::which(&request.program).unwrap_or_else(|_| program.clone());
    let shown = Path::new(&request.program).file_name().unwrap_or(&request.program);
    let mut receipt = Receipt {
        id: 0,
        title: request.title.clone().unwrap_or_else(|| shown.to_string_lossy().into_owned()),
        command: std::iter::once(&request.program)
            .chain(&request.args)
            .map(|a| a.to_string_lossy().into_owned())
            .collect(),
        started: started.to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        duration_ms,
        exit_code: outcome.exit_code,
        children_followed: outcome.children_followed,
        stopped_early: outcome.stopped_early,
        watched: request.places.roots.iter().map(|r| r.path.to_string_lossy().into_owned()).collect(),
        unreadable_folders: scanner.unreadable.load(Ordering::Relaxed),
        system: system::compare(&system_before, &system_after),
        unsigned: signature::unsigned(&checked, &files),
        files,
        activity: Some(outcome.activity),
        sandboxed: false,
    };
    store::save_new(&mut receipt)?;
    Ok(receipt)
}

fn resolve(program: &OsStr, args: &[OsString]) -> Result<(PathBuf, Vec<OsString>)> {
    let path = which::which(program).with_context(|| format!("Cannot find a program called {}", program.display()))?;
    let is_msi = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("msi"));
    if is_msi {
        let mut msi_args = vec![OsString::from("/i"), path.into_os_string()];
        msi_args.extend_from_slice(args);
        return Ok((which::which("msiexec.exe")?, msi_args));
    }
    Ok((path, args.to_vec()))
}

fn execute(
    program: &Path,
    args: &[OsString],
    request: &Request,
    control: &Control,
    on_phase: &mut impl FnMut(Phase),
) -> Result<Outcome> {
    let mut command = Command::new(program);
    // Suspended until it is in the job, so no child can slip out first.
    command.args(args).creation_flags(CREATE_SUSPENDED.0);
    if let Some(folder) = &request.folder {
        command.current_dir(folder);
    }
    let mut watcher = Watcher::new();
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) if e.raw_os_error() == Some(ERROR_ELEVATION_REQUIRED) => {
            return execute_elevated(program, args, request, control, on_phase);
        }
        Err(e) => return Err(e).with_context(|| format!("Cannot start {}", program.display())),
    };

    let job = match follow(&child) {
        Ok(job) => job,
        Err(e) => {
            let _ = child.kill();
            return Err(e);
        }
    };

    let mut exit_code = None;
    let stopped_early = wait(request.child_grace, control, on_phase, |exited| {
        if !*exited && let Some(status) = child.try_wait()? {
            exit_code = status.code();
            *exited = true;
        }
        let pids = job.pids();
        watcher.look(&pids);
        Ok(!pids.is_empty())
    })?;
    Ok(Outcome { activity: watcher.finish(), exit_code, children_followed: true, stopped_early })
}

/// Polls until the program and its children are gone. `check` updates whether the program has
/// exited and returns whether any of its processes are alive. Returns true if it gave up waiting.
pub(crate) fn wait(
    child_grace: Option<Duration>,
    control: &Control,
    on_phase: &mut impl FnMut(Phase),
    mut check: impl FnMut(&mut bool) -> Result<bool>,
) -> Result<bool> {
    let mut exited = false;
    let mut exited_at = None;
    loop {
        let alive = check(&mut exited)?;
        if exited {
            if !alive {
                return Ok(false);
            }
            if exited_at.is_none() {
                exited_at = Some(Instant::now());
                on_phase(Phase::WaitingForChildren);
            }
        }
        let grace_over = matches!((exited_at, child_grace), (Some(at), Some(grace)) if at.elapsed() >= grace);
        if control.finished() || grace_over {
            return Ok(true);
        }
        std::thread::sleep(POLL);
    }
}

pub(crate) struct Owned(pub HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this guard and closed once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub(crate) struct Job(Owned);

impl Job {
    pub fn new() -> Result<Self> {
        // SAFETY: the new handle is guarded at once.
        Ok(Self(Owned(unsafe { CreateJobObjectW(None, PCWSTR::null())? })))
    }

    pub fn handle(&self) -> HANDLE {
        self.0.0
    }

    pub fn pids(&self) -> HashSet<u32> {
        const MOST: usize = 4096;
        // JOBOBJECT_BASIC_PROCESS_ID_LIST: two u32 counts, then the ids.
        let mut list = vec![0usize; 1 + MOST];
        // SAFETY: the buffer is live, aligned and its exact size is passed. If there are more
        // processes than fit, the call fails but still fills in as many as it can.
        unsafe {
            let _ = QueryInformationJobObject(
                Some(self.0.0),
                JobObjectBasicProcessIdList,
                list.as_mut_ptr().cast(),
                size_of_val(list.as_slice()) as u32,
                None,
            );
        }
        list[1..].iter().take_while(|pid| **pid != 0).map(|pid| *pid as u32).collect()
    }
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtResumeProcess(process: *mut std::ffi::c_void) -> i32;
}

/// Puts a suspended child in a job and lets it run.
fn follow(child: &std::process::Child) -> Result<Job> {
    let process = child.as_raw_handle();
    // SAFETY: `process` stays valid while `child` is borrowed; the job handle is guarded.
    unsafe {
        let job = Job::new()?;
        AssignProcessToJobObject(job.0.0, HANDLE(process))?;
        let status = NtResumeProcess(process);
        if status < 0 {
            bail!("Cannot resume the program (NTSTATUS {status:#x})");
        }
        Ok(job)
    }
}

/// Starts the program through the normal Windows administrator prompt. A process with more
/// rights than ours cannot join our job, so its children are found by their parent instead. One whose
/// parent is gone before we look is missed.
fn execute_elevated(
    program: &Path,
    args: &[OsString],
    request: &Request,
    control: &Control,
    on_phase: &mut impl FnMut(Phase),
) -> Result<Outcome> {
    let file = wide(program.as_os_str());
    let params = wide(&join_args(args));
    let folder = request.folder.as_ref().map(|f| wide(f.as_os_str()));
    let mut watcher = Watcher::new();
    let already_running: HashSet<u32> = processes().iter().map(|p| p.pid).collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        lpDirectory: folder.as_ref().map_or(PCWSTR::null(), |f| PCWSTR(f.as_ptr())),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    // SAFETY: every string is NUL-terminated and outlives the call.
    if unsafe { ShellExecuteExW(&mut info) }.is_err() {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_CANCELLED) {
            bail!("The administrator prompt was declined, so nothing ran");
        }
        return Err(e).with_context(|| format!("Cannot start {} as administrator", program.display()));
    }
    let process = Owned(info.hProcess);
    // SAFETY: `process` is a live handle owned above, here and in the closure below.
    let mut family = HashSet::from([unsafe { GetProcessId(process.0) }]);
    let mut exit_code = None;
    let stopped_early = wait(request.child_grace, control, on_phase, |exited| {
        if !*exited && unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
            let mut code = 0;
            exit_code = unsafe { GetExitCodeProcess(process.0, &mut code) }.ok().map(|()| code as i32);
            *exited = true;
        }
        let now = processes();
        loop {
            let known = family.len();
            for p in &now {
                if family.contains(&p.parent) && !already_running.contains(&p.pid) {
                    family.insert(p.pid);
                }
            }
            if family.len() == known {
                break;
            }
        }
        let alive: HashSet<u32> = now.iter().map(|p| p.pid).filter(|pid| family.contains(pid)).collect();
        watcher.look(&alive);
        Ok(!alive.is_empty())
    })?;
    Ok(Outcome { activity: watcher.finish(), exit_code, children_followed: false, stopped_early })
}

pub(crate) fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// Quotes arguments the way `CommandLineToArgvW` reads them back.
pub(crate) fn join_args(args: &[OsString]) -> OsString {
    let mut line = String::new();
    for arg in args {
        if !line.is_empty() {
            line.push(' ');
        }
        let arg = arg.to_string_lossy();
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            line.push_str(&arg);
            continue;
        }
        line.push('"');
        let mut slashes = 0;
        for c in arg.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    line.extend(std::iter::repeat_n('\\', slashes + 1));
                    slashes = 0;
                }
                _ => slashes = 0,
            }
            line.push(c);
        }
        line.extend(std::iter::repeat_n('\\', slashes));
        line.push('"');
    }
    line.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_arguments_survive_windows_parsing() {
        let args = [r"C:\My Dir\", r#"say "hi""#, "plain", ""].map(OsString::from);
        assert_eq!(join_args(&args), OsString::from(r#""C:\My Dir\\" "say \"hi\"" plain """#));
    }
}
