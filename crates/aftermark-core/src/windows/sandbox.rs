//! Runs a program in a throwaway AppContainer, the isolation Windows uses for Store apps.
//!
//! The program can read Windows and Program Files, but not the user's own files, and it can only
//! write to a folder that is deleted afterwards. Nothing is redirected: a write elsewhere fails.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString, c_void};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ELEVATION_REQUIRED, ERROR_ILLEGAL_DLL_RELOCATION, HANDLE, HLOCAL,
    LocalFree, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, GetAppContainerFolderPath,
};
use windows::Win32::Security::{
    CreateWellKnownSid, FreeSid, PSID, SECURITY_CAPABILITIES, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES,
    WinCapabilityInternetClientSid,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
use windows::Win32::System::JobObjects::{
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
    JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::System::SystemServices::SE_GROUP_ENABLED;
use windows::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcess, GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR, w};

use super::net::processes;
use super::process::{Job, Owned, join_args, wide};
use super::signature;
use crate::activity::Watcher;
use crate::places::{Places, same};
use crate::runner::{Control, Phase, wait};
use crate::sandbox::Request;
use crate::scan::Scanner;
use crate::{Receipt, diff, store};

/// Stands in for the real folder, which is gone by the time anyone reads the receipt.
const SHOWN_AS: &str = "sandbox:";

pub(crate) fn run(request: &Request, control: &Control, mut on_phase: impl FnMut(Phase)) -> Result<Receipt> {
    let program = which::which(&request.program)
        .with_context(|| format!("Cannot find a program called {}", request.program.display()))?;
    // Also turns forward slashes around, which later comparisons rely on.
    let program = std::path::absolute(program)?;
    if program.extension().is_some_and(|e| e.eq_ignore_ascii_case("msi")) {
        bail!("Windows installs .msi packages through a system service, which the sandbox cannot contain");
    }

    on_phase(Phase::LookingBefore);
    sweep();
    let container = Container::create()?;
    let work = container.folder.join("Work");
    fs::create_dir_all(&work)?;
    if let Some(folder) = &request.bring {
        copy_folder(folder, &work).with_context(|| format!("Cannot copy {}", folder.display()))?;
    }
    let inside = place_program(&program, request.bring.as_deref(), &work)?;
    let environment = environment(&container.folder)?;

    let places = Places::only(std::slice::from_ref(&container.folder))?;
    let scanner = Scanner::new(&places);
    let before = scanner.scan();

    on_phase(Phase::Running);
    let started = chrono::Local::now();
    let clock = Instant::now();
    let mut watcher = Watcher::new();
    let job = locked_job()?;
    let process = launch(&inside, &request.args, &work, &environment, &container, &job, request.network)?;
    let mut exit_code = None;
    let stopped_early = wait(request.child_grace, control, &mut on_phase, |exited| {
        // SAFETY: `process` is a live handle owned by this function.
        if !*exited && unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
            let mut code = 0;
            exit_code = unsafe { GetExitCodeProcess(process.0, &mut code) }.ok().map(|()| code as i32);
            *exited = true;
        }
        let pids = job.pids();
        watcher.look(&pids);
        Ok(!pids.is_empty())
    })?;
    let duration_ms = clock.elapsed().as_millis() as u64;
    end_all(&job)?;

    on_phase(Phase::LookingAfter);
    let mut files = diff::compare(&places, &scanner, &before, &scanner.scan());
    let mut unsigned = signature::unsigned(&program, &files);
    let real = container.folder.to_string_lossy().into_owned();
    for path in files.iter_mut().map(|f| &mut f.path).chain(&mut unsigned) {
        if let Some(rest) = path.strip_prefix(&real) {
            *path = format!("{SHOWN_AS}{rest}");
        }
    }

    let name = program.file_name().unwrap_or(program.as_os_str()).to_string_lossy().into_owned();
    let mut receipt = Receipt {
        id: 0,
        title: request.title.clone().unwrap_or(name),
        command: std::iter::once(&request.program)
            .chain(&request.args)
            .map(|a| a.to_string_lossy().into_owned())
            .collect(),
        started: started.to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        duration_ms,
        exit_code,
        children_followed: true,
        stopped_early,
        watched: vec![SHOWN_AS.into()],
        unreadable_folders: scanner.unreadable.load(Ordering::Relaxed),
        system: Vec::new(),
        files,
        activity: Some(watcher.finish()),
        unsigned,
        sandboxed: true,
    };
    store::save_new(&mut receipt)?;
    Ok(receipt)
}

/// Returns the path to start. Programs in shared locations are readable from inside as they are.
fn place_program(program: &Path, brought: Option<&Path>, work: &Path) -> Result<PathBuf> {
    if let Some(folder) = brought
        && let Ok(relative) = std::path::absolute(program)?.strip_prefix(std::path::absolute(folder)?)
    {
        return Ok(work.join(relative));
    }
    let shared = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .any(|base| is_within(program, Path::new(&base)));
    if shared {
        return Ok(program.into());
    }
    let copy = work.join(program.file_name().context("The program has no file name")?);
    copy_file(program, &copy).with_context(|| format!("Cannot copy {}", program.display()))?;
    Ok(copy)
}

fn is_within(path: &Path, base: &Path) -> bool {
    path.ancestors().any(|a| same(a, base))
}

/// Copies the content only, so the new file always gets the sandbox folder's permissions.
fn copy_file(from: &Path, to: &Path) -> std::io::Result<()> {
    std::io::copy(&mut fs::File::open(from)?, &mut fs::File::create(to)?).map(|_| ())
}

/// Links are left out: following them could pull in files the user did not mean to share.
fn copy_folder(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_folder(&entry.path(), &target)?;
        } else if kind.is_file() {
            copy_file(&entry.path(), &target)?;
        }
    }
    Ok(())
}

/// A small, clean environment. The user's own variables often hold tokens, so they stay out.
fn environment(folder: &Path) -> Result<Vec<u16>> {
    const KEPT: [&str; 16] = [
        "SystemRoot",
        "windir",
        "SystemDrive",
        "ComSpec",
        "PATHEXT",
        "OS",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "CommonProgramW6432",
        "ProgramData",
        "PUBLIC",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
    ];
    let mut variables: BTreeMap<String, OsString> =
        KEPT.into_iter().filter_map(|name| Some((name.to_string(), std::env::var_os(name)?))).collect();

    let readable: Vec<PathBuf> = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(Into::into)
        .collect();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let path = std::env::split_paths(&path).filter(|p| readable.iter().any(|base| is_within(p, base)));
    variables.insert("PATH".into(), std::env::join_paths(path)?);

    let profile = folder.join("Profile");
    for (name, below) in [
        ("USERPROFILE", ""),
        ("LOCALAPPDATA", r"AppData\Local"),
        ("APPDATA", r"AppData\Roaming"),
        ("TEMP", r"AppData\Local\Temp"),
        ("TMP", r"AppData\Local\Temp"),
    ] {
        let path = profile.join(below);
        fs::create_dir_all(&path)?;
        variables.insert(name.into(), path.components().as_path().into());
    }
    variables.insert("USERNAME".into(), "sandbox".into());

    // Windows expects names sorted without regard to case.
    let mut sorted: Vec<_> = variables.into_iter().collect();
    sorted.sort_by_key(|(name, _)| name.to_uppercase());
    let mut block = Vec::new();
    for (name, value) in sorted {
        let mut line = OsString::from(name);
        line.push("=");
        line.push(value);
        block.extend(wide(&line));
    }
    block.push(0);
    Ok(block)
}

/// Removes sandboxes whose Aftermark is no longer running, for example after a crash.
fn sweep() {
    let Some(packages) = dirs::data_local_dir().map(|d| d.join("Packages")) else { return };
    let running: Vec<u32> = processes().iter().map(|p| p.pid).collect();
    for entry in fs::read_dir(packages).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let parts: Vec<_> = name.split('.').collect();
        let ["aftermark", pid, time, number] = parts[..] else { continue };
        let Ok(pid) = pid.parse::<u32>() else { continue };
        if time.parse::<u64>().is_err() || number.parse::<u32>().is_err() || running.contains(&pid) {
            continue;
        }
        if fs::remove_dir_all(entry.path()).is_ok() {
            let name = wide(OsStr::new(&name));
            // SAFETY: `name` is NUL-terminated.
            let _ = unsafe { DeleteAppContainerProfile(PCWSTR(name.as_ptr())) };
        }
    }
}

/// An AppContainer identity with its own storage folder, both removed on drop.
struct Container {
    name: Vec<u16>,
    sid: PSID,
    folder: PathBuf,
}

impl Container {
    fn create() -> Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "Aftermark.{}.{}.{}",
            std::process::id(),
            chrono::Utc::now().timestamp_millis(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let name = wide(OsStr::new(&name));
        // SAFETY: all strings are NUL-terminated and live for the calls. Returned strings are
        // copied and then freed with the allocator each function documents.
        unsafe {
            let sid = CreateAppContainerProfile(PCWSTR(name.as_ptr()), w!("Aftermark sandbox"), w!("Temporary"), None)
                .context("Cannot create the sandbox")?;
            let mut container = Self { name, sid, folder: PathBuf::new() };
            let mut text = PWSTR::null();
            ConvertSidToStringSidW(sid, &mut text)?;
            let folder = GetAppContainerFolderPath(PCWSTR(text.0));
            LocalFree(Some(HLOCAL(text.0.cast())));
            let folder = folder?;
            container.folder = PathBuf::from(folder.to_string()?);
            CoTaskMemFree(Some(folder.0.cast()));
            Ok(container)
        }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // The profile owns the parent of the folder we use.
        if let Some(storage) = self.folder.parent().filter(|p| !p.as_os_str().is_empty()) {
            // A virus scanner can hold a new file open for a moment.
            for _ in 0..20 {
                if fs::remove_dir_all(storage).is_ok() || !storage.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        // SAFETY: `name` is NUL-terminated and `sid` came from CreateAppContainerProfile.
        unsafe {
            let _ = DeleteAppContainerProfile(PCWSTR(self.name.as_ptr()));
            FreeSid(self.sid);
        }
    }
}

/// A job that takes its processes down with it and keeps them off the clipboard and settings.
fn locked_job() -> Result<Job> {
    let job = Job::new()?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS,
    };
    // SAFETY: both structures are live and passed with their exact sizes.
    unsafe {
        SetInformationJobObject(
            job.handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )?;
        SetInformationJobObject(
            job.handle(),
            JobObjectBasicUIRestrictions,
            (&raw const ui).cast(),
            size_of_val(&ui) as u32,
        )?;
    }
    Ok(job)
}

fn end_all(job: &Job) -> Result<()> {
    // SAFETY: the job handle is live.
    unsafe { TerminateJobObject(job.handle(), 1)? };
    let clock = Instant::now();
    while !job.pids().is_empty() && clock.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn launch(
    program: &Path,
    args: &[OsString],
    work: &Path,
    environment: &[u16],
    container: &Container,
    job: &Job,
    network: bool,
) -> Result<Owned> {
    let is_script = program.extension().is_some_and(|e| ["bat", "cmd"].iter().any(|x| e.eq_ignore_ascii_case(x)));
    // cmd lists every parent of an absolute script path, and the sandbox cannot see those.
    let start = match program.strip_prefix(work) {
        Ok(relative) if is_script => Path::new(".").join(relative).into_os_string(),
        _ => program.as_os_str().to_owned(),
    };
    let mut words = vec![start];
    words.extend_from_slice(args);
    let line = join_args(&words);
    let line = if is_script {
        let shell = std::env::var_os("ComSpec").context("ComSpec is not set")?;
        let mut full = join_args(&[shell]);
        // With /s, cmd drops exactly the outer pair of quotes.
        full.push(" /d /s /c \"");
        full.push(line);
        full.push("\"");
        full
    } else {
        line
    };
    let mut line = wide(&line);
    let folder = wide(work.as_os_str());

    let mut internet = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let internet_sid = PSID(internet.as_mut_ptr().cast());
    let mut length = internet.len() as u32;
    // SAFETY: the buffer is as large as any SID can be.
    unsafe { CreateWellKnownSid(WinCapabilityInternetClientSid, None, Some(internet_sid), &mut length)? };
    let mut capability = SID_AND_ATTRIBUTES { Sid: internet_sid, Attributes: SE_GROUP_ENABLED as u32 };
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: container.sid,
        // Windows rejects a pointer to an empty list.
        Capabilities: if network { &mut capability } else { std::ptr::null_mut() },
        CapabilityCount: u32::from(network),
        Reserved: 0,
    };

    let std_handles = inheritable_std_handles();
    let mut shared: Vec<HANDLE> = std_handles.iter().map(|h| h.0).collect();
    // The list must not name a handle twice.
    shared.sort_unstable_by_key(|h| h.0);
    shared.dedup();
    let jobs = [job.handle()];

    let mut attributes = Attributes::new(3)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, std::slice::from_ref(&capabilities))?;
    // Starting inside the job leaves no moment in which the program runs unwatched.
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    let mut startup = STARTUPINFOEXW { lpAttributeList: attributes.list(), ..Default::default() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    let share_console = std_handles.len() == 3;
    if share_console {
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &shared)?;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = std_handles[0].0;
        startup.StartupInfo.hStdOutput = std_handles[1].0;
        startup.StartupInfo.hStdError = std_handles[2].0;
    }

    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every buffer and handle referenced by the arguments is a local that outlives the call.
    let result = unsafe {
        CreateProcessW(
            PCWSTR::null(),
            Some(PWSTR(line.as_mut_ptr())),
            None,
            None,
            share_console,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            Some(environment.as_ptr().cast()),
            PCWSTR(folder.as_ptr()),
            &startup.StartupInfo,
            &mut info,
        )
    };
    if let Err(e) = result {
        if e.code() == ERROR_ILLEGAL_DLL_RELOCATION.to_hresult() {
            bail!(
                "This program was built to load at one fixed place in memory, and Windows does not allow that in \
                 the sandbox. Nothing ran. It can only run outside the sandbox"
            );
        }
        if e.code() == ERROR_ELEVATION_REQUIRED.to_hresult() {
            bail!(
                "This program asks for administrator rights, which the sandbox does not give. Nothing ran. It can only run outside the sandbox"
            );
        }
        return Err(e).with_context(|| format!("Cannot start {} in the sandbox", program.display()));
    }
    drop(Owned(info.hThread));
    Ok(Owned(info.hProcess))
}

/// Copies of our own input and output that a child may inherit. Empty for the desktop app.
fn inheritable_std_handles() -> Vec<Owned> {
    let copies = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].into_iter().filter_map(|which| {
        // SAFETY: the source handle is checked before use and the copy is owned by the guard.
        unsafe {
            let handle = GetStdHandle(which).ok().filter(|h| !h.is_invalid())?;
            let own = GetCurrentProcess();
            let mut copy = HANDLE::default();
            DuplicateHandle(own, handle, own, &mut copy, 0, true, DUPLICATE_SAME_ACCESS).ok()?;
            Some(Owned(copy))
        }
    });
    copies.collect()
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new(count: u32) -> Result<Self> {
        let mut size = 0;
        // SAFETY: the first call only reports the size; the second gets a buffer of that size.
        unsafe {
            let _ = InitializeProcThreadAttributeList(None, count, None, &mut size);
            let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
            let list = LPPROC_THREAD_ATTRIBUTE_LIST(buffer.as_mut_ptr().cast());
            InitializeProcThreadAttributeList(Some(list), count, None, &mut size)?;
            Ok(Self(buffer))
        }
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.0.as_mut_ptr().cast())
    }

    /// `value` must stay alive until the process is created.
    fn set<T>(&mut self, attribute: u32, value: &[T]) -> Result<()> {
        let list = self.list();
        // SAFETY: the list was initialized in `new`, and the value is passed with its exact size.
        unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                attribute as usize,
                Some(value.as_ptr().cast::<c_void>()),
                size_of_val(value),
                None,
                None,
            )?;
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: initialized in `new` and deleted once.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}
