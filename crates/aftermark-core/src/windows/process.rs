//! Starting programs and keeping track of what they start.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList, QueryInformationJobObject,
};
use windows::Win32::System::Threading::{CREATE_SUSPENDED, GetExitCodeProcess, GetProcessId, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

use crate::activity::{Family, Watcher};
use crate::runner::{Control, Outcome, Phase, Request, wait};

const ERROR_ELEVATION_REQUIRED: i32 = 740;
const ERROR_CANCELLED: i32 = 1223;

/// Whether the desktop app should offer to run this file.
pub fn is_runnable(path: &Path) -> bool {
    path.extension().is_some_and(|e| ["exe", "msi", "bat", "cmd"].iter().any(|r| e.eq_ignore_ascii_case(r)))
}

pub(crate) fn resolve(program: &OsStr, args: &[OsString]) -> Result<(PathBuf, Vec<OsString>)> {
    let path = which::which(program).with_context(|| format!("Cannot find a program called {}", program.display()))?;
    // Also turns forward slashes around, which later comparisons rely on.
    let path = std::path::absolute(path)?;
    let is_msi = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("msi"));
    if is_msi {
        let mut msi_args = vec![OsString::from("/i"), path.into_os_string()];
        msi_args.extend_from_slice(args);
        return Ok((which::which("msiexec.exe")?, msi_args));
    }
    Ok((path, args.to_vec()))
}

pub(crate) fn execute(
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
    let mut family = Family::new(None);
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
    family.add(unsafe { GetProcessId(process.0) });
    let mut exit_code = None;
    let stopped_early = wait(request.child_grace, control, on_phase, |exited| {
        if !*exited && unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
            let mut code = 0;
            exit_code = unsafe { GetExitCodeProcess(process.0, &mut code) }.ok().map(|()| code as i32);
            *exited = true;
        }
        let alive = family.alive();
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
