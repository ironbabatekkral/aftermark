//! A sandbox made of Linux namespaces.
//!
//! System folders are covered by overlays: the program sees the real files, and its changes land
//! in a separate folder. That folder is the receipt. The user's home is replaced by an empty one.
//!
//! The setup needs a single-threaded process, so Aftermark starts itself again: that helper builds
//! the namespaces, and its child is process 1 inside.

use std::ffi::{CString, OsStr};
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::net::{HELPER_NAME, is_running};
use super::process::{code, resolve};
use super::system::derive;
use crate::activity::{Family, Watcher};
use crate::places::{Places, within};
use crate::runner::{Control, Phase, wait};
use crate::sandbox::Request;
use crate::scan::{Scanner, modified_nanos};
use crate::{Change, FileChange, FileKind, Receipt, diff, store};

const HELPER_ARGUMENT: &str = "__aftermark_sandbox";
/// Folders whose changes are caught, with how deep new files may be placed.
const COVERED: [(&str, usize); 5] = [("usr", 5), ("etc", 3), ("opt", 2), ("var", 4), ("srv", 2)];
/// Shown as they are, without write access.
const READ_ONLY: [&str; 8] = ["bin", "sbin", "lib", "lib32", "lib64", "libx32", "nix", "gnu"];
const DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];
const WORK: &str = "Work";

#[derive(Serialize, Deserialize)]
struct Job {
    program: Vec<u8>,
    args: Vec<Vec<u8>>,
    network: bool,
    home: PathBuf,
}

pub(crate) fn run(request: &Request, control: &Control, mut on_phase: impl FnMut(Phase)) -> Result<Receipt> {
    // SAFETY: reads a number.
    if unsafe { libc::geteuid() } == 0 {
        bail!("Run the sandbox as a normal user. Root inside would be root outside too");
    }
    let (program, args) = resolve(&request.program, &request.args)?;
    let home = dirs::home_dir().context("The system did not report a home folder")?;

    on_phase(Phase::LookingBefore);
    let session = Session::create()?;
    let work = session.home().join(WORK);
    fs::create_dir_all(&work)?;
    if let Some(folder) = &request.bring {
        copy_folder(folder, &work).with_context(|| format!("Cannot copy {}", folder.display()))?;
    }
    let inside = place_program(&program, request.bring.as_deref(), &work, &home.join(WORK))?;
    let job = Job {
        program: inside.as_os_str().as_bytes().to_vec(),
        args: args.iter().map(|a| a.as_bytes().to_vec()).collect(),
        network: request.network,
        home: home.clone(),
    };
    fs::write(session.0.join("job"), serde_json::to_vec(&job)?)?;

    let places = Places::only(&[session.home(), session.temp()])?;
    let scanner = Scanner::new(&places);
    let before = scanner.scan();

    on_phase(Phase::Running);
    let started = chrono::Local::now();
    let clock = Instant::now();
    let mut watcher = Watcher::new();
    let mut family = Family::new(None);
    let mut helper = Command::new("/proc/self/exe")
        .arg(HELPER_ARGUMENT)
        .arg(&session.0)
        .env_clear()
        .spawn()
        .context("Cannot start the sandbox")?;
    family.add(helper.id());
    let mut exit_code = None;
    let mut helper_gone = false;
    let waited = wait(request.child_grace, control, &mut on_phase, |exited| {
        // The helper stays until everything inside is gone, so the program reports through a file.
        helper_gone |= helper.try_wait()?.is_some();
        if !*exited {
            exit_code = session.exit_code();
            *exited = exit_code.is_some() || helper_gone;
        }
        if *exited && !helper_gone {
            // Usually it follows within moments, which is not worth calling a wait.
            std::thread::sleep(Duration::from_millis(100));
            helper_gone = helper.try_wait()?.is_some();
        }
        watcher.look(&family.alive());
        Ok(!helper_gone)
    });
    let duration_ms = clock.elapsed().as_millis() as u64;
    // Process 1 dies with the helper, and the kernel ends everything else with process 1.
    let _ = helper.kill();
    helper.wait()?;
    let ending = Instant::now();
    while !family.alive().is_empty() && ending.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let stopped_early = waited?;
    session.check()?;

    on_phase(Phase::LookingAfter);
    let mut files = diff::compare(&places, &scanner, &before, &scanner.scan());
    for f in &mut files {
        f.path = session.show(Path::new(&f.path), &home);
    }
    for (name, _) in COVERED {
        overlay_changes(&session.upper().join(name), &Path::new("/").join(name), &mut files);
    }
    let system = derive(&files, |path| session.locate(Path::new(path), &home));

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
        watched: vec!["/".into()],
        unreadable_folders: scanner.unreadable.load(Ordering::Relaxed),
        system,
        files,
        activity: Some(watcher.finish()),
        unsigned: Vec::new(),
        sandboxed: true,
    };
    store::save_new(&mut receipt)?;
    Ok(receipt)
}

/// Returns the path to start, as seen from inside.
fn place_program(program: &Path, brought: Option<&Path>, work: &Path, shown_work: &Path) -> Result<PathBuf> {
    if let Some(folder) = brought
        && let Ok(relative) = std::path::absolute(program)?.strip_prefix(std::path::absolute(folder)?)
    {
        return Ok(shown_work.join(relative));
    }
    let system = COVERED.iter().map(|c| c.0).chain(READ_ONLY);
    if system.into_iter().any(|top| within(program, &Path::new("/").join(top))) {
        return Ok(program.into());
    }
    let name = program.file_name().context("The program has no file name")?;
    fs::copy(program, work.join(name)).with_context(|| format!("Cannot copy {}", program.display()))?;
    Ok(shown_work.join(name))
}

/// Links are left out: following them could pull in files the user did not mean to share.
fn copy_folder(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_folder(&entry.path(), &target)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Reads an overlay's upper folder: what is in there was added or changed, and a character
/// device numbered 0 marks something that was removed.
fn overlay_changes(upper: &Path, lower: &Path, out: &mut Vec<FileChange>) {
    let Ok(entries) = fs::read_dir(upper) else { return };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        let below = lower.join(entry.file_name());
        let old = fs::symlink_metadata(&below).ok();
        let old_size = old.as_ref().filter(|m| m.is_file()).map_or(0, fs::Metadata::len);
        let mut push = |change, kind, size, old_size| {
            out.push(FileChange {
                change,
                kind,
                path: below.to_string_lossy().into_owned(),
                size,
                old_size,
                modified: modified_nanos(&meta),
                likely_ours: true,
            });
        };
        let change = if old.is_some() { Change::Modified } else { Change::Added };
        if meta.file_type().is_char_device() && meta.rdev() == 0 {
            if let Some(old) = old {
                let kind = if old.is_dir() { FileKind::Folder } else { FileKind::File };
                push(Change::Removed, kind, 0, old_size);
            }
        } else if meta.is_dir() {
            if !old.is_some_and(|m| m.is_dir()) {
                push(Change::Added, FileKind::Folder, 0, 0);
            }
            overlay_changes(&entry.path(), &below, out);
        } else if meta.is_symlink() {
            push(change, FileKind::Link, 0, old_size);
        } else if !old.as_ref().is_some_and(|m| {
            m.is_file() && m.len() == meta.len() && (m.len() == 0 || m.modified().ok() == meta.modified().ok())
        }) {
            push(change, FileKind::File, meta.len(), old_size);
        }
    }
}

/// Everything one sandbox writes. Deleted on drop.
struct Session(PathBuf);

impl Session {
    fn create() -> Result<Self> {
        let all = store::home()?.join("sandbox");
        fs::create_dir_all(&all)?;
        // Left behind by an Aftermark that was killed.
        for old in fs::read_dir(&all)?.flatten() {
            let owner = old.file_name().to_str().and_then(|n| n.split('-').next()?.parse().ok());
            if owner.is_none_or(|pid| !is_running(pid)) {
                delete(&old.path());
            }
        }
        let name = format!("{}-{}", std::process::id(), chrono::Utc::now().timestamp_micros());
        let session = Self(all.join(name));
        for folder in ["upper", "work", "root"] {
            fs::create_dir_all(session.0.join(folder))?;
        }
        fs::create_dir(session.home())?;
        fs::create_dir(session.temp())?;
        fs::set_permissions(&session.0, Permissions::from_mode(0o700))?;
        Ok(session)
    }

    fn upper(&self) -> PathBuf {
        self.0.join("upper")
    }

    fn home(&self) -> PathBuf {
        self.0.join("home")
    }

    fn temp(&self) -> PathBuf {
        self.0.join("tmp")
    }

    fn exit_code(&self) -> Option<i32> {
        fs::read_to_string(self.0.join("status")).ok()?.trim_end().parse().ok()
    }

    fn check(&self) -> Result<()> {
        match fs::read_to_string(self.0.join("error")) {
            Ok(error) if !error.is_empty() => bail!("{error}"),
            _ => Ok(()),
        }
    }

    /// The path the program itself saw.
    fn show(&self, path: &Path, home: &Path) -> String {
        let shown = if let Ok(rest) = path.strip_prefix(self.home()) {
            home.join(rest)
        } else if let Ok(rest) = path.strip_prefix(self.temp()) {
            Path::new("/tmp").join(rest)
        } else {
            path.into()
        };
        shown.to_string_lossy().into_owned()
    }

    fn locate(&self, path: &Path, home: &Path) -> PathBuf {
        if let Ok(rest) = path.strip_prefix(home) {
            self.home().join(rest)
        } else if let Ok(rest) = path.strip_prefix("/tmp") {
            self.temp().join(rest)
        } else {
            self.upper().join(path.strip_prefix("/").unwrap_or(path))
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        delete(&self.0);
    }
}

/// Programs and overlayfs both leave folders that even their owner cannot enter.
fn delete(folder: &Path) {
    fn open_up(folder: &Path) {
        let _ = fs::set_permissions(folder, Permissions::from_mode(0o700));
        for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                open_up(&entry.path());
            }
        }
    }
    if fs::remove_dir_all(folder).is_err() {
        open_up(folder);
        let _ = fs::remove_dir_all(folder);
    }
}

// ---- Inside the helper. One thread, and no way back.

pub(crate) fn enter_if_asked() {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new(HELPER_ARGUMENT)) {
        return;
    }
    let session = Session(args.next().unwrap_or_default().into());
    let status = match helper(&session) {
        Ok(code) => code,
        Err(e) => {
            let _ = fs::write(session.0.join("error"), format!("{e:#}"));
            125
        }
    };
    // Skips Session's cleanup, which belongs to the process that made it.
    std::process::exit(status);
}

fn helper(session: &Session) -> Result<i32> {
    let job: Job = serde_json::from_slice(&fs::read(session.0.join("job"))?)?;
    // Opened now: the path is out of reach once the root folder changes.
    let mut status_file = File::create(session.0.join("status"))?;
    let mut error_file = File::create(session.0.join("error"))?;
    // SAFETY: reads two numbers.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };

    let mut spaces =
        libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
    if !job.network {
        spaces |= libc::CLONE_NEWNET;
    }
    const BLOCKED: &str = "This system does not let programs create sandboxes (user namespaces are off). \
        On Ubuntu 24.04 and later, see the Sandbox section of the README";
    // SAFETY: the process has one thread and only changes its own namespaces.
    check(unsafe { libc::unshare(spaces) }).context(BLOCKED)?;
    fs::write("/proc/self/setgroups", "deny").context(BLOCKED)?;
    fs::write("/proc/self/uid_map", format!("0 {uid} 1")).context(BLOCKED)?;
    fs::write("/proc/self/gid_map", format!("0 {gid} 1")).context(BLOCKED)?;
    // A nested user namespace would hand back the rights dropped below.
    fs::write("/proc/sys/user/max_user_namespaces", "0").context("Cannot lock the sandbox")?;
    name_and_tie_to_parent();

    let root = session.0.join("root");
    build_root(session, &root, &job).context(
        "Cannot set up the sandbox. The disk that holds ~/.local/share/Aftermark must support overlays, \
         such as ext4 or btrfs",
    )?;

    // The new process namespace only applies to children.
    // SAFETY: with one thread, the child may do anything the parent could.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error().into()),
        0 => {
            let code = first_process(&root, &job, &mut status_file).unwrap_or_else(|e| {
                let _ = write!(error_file, "{e:#}");
                125
            });
            std::process::exit(code)
        }
        child => {
            let mut status = 0;
            // SAFETY: `status` is live and `child` is ours.
            unsafe { libc::waitpid(child, &mut status, 0) };
            Ok(0)
        }
    }
}

fn name_and_tie_to_parent() {
    // SAFETY: the name is NUL-terminated; both calls only affect this process.
    unsafe {
        libc::prctl(libc::PR_SET_NAME, HELPER_NAME.as_ptr());
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }
}

fn build_root(session: &Session, root: &Path, job: &Job) -> Result<()> {
    mount(None, Path::new("/"), None, libc::MS_REC | libc::MS_PRIVATE, None)?;
    mount(Some("tmpfs"), root, Some("tmpfs"), libc::MS_NOSUID | libc::MS_NODEV, Some("mode=755"))?;

    for (name, depth) in COVERED {
        let lower = Path::new("/").join(name);
        let target = root.join(name);
        if !fs::symlink_metadata(&lower).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let upper = session.upper().join(name);
        let work = session.0.join("work").join(name);
        fs::create_dir(&work)?;
        make_writable(&lower, &upper, depth)?;
        if name == "var" {
            for folder in ["lib/dpkg", "lib/dpkg/triggers"] {
                adopt_files(&lower.join(folder), &upper.join(folder))?;
            }
        }
        fs::create_dir(&target)?;
        let options =
            format!("userxattr,lowerdir={},upperdir={},workdir={}", escape(&lower), escape(&upper), escape(&work));
        mount(Some("overlay"), &target, Some("overlay"), libc::MS_NODEV, Some(&options))
            .with_context(|| format!("Cannot cover {}", lower.display()))?;
    }
    for name in READ_ONLY {
        let original = Path::new("/").join(name);
        let target = root.join(name);
        let Ok(meta) = fs::symlink_metadata(&original) else { continue };
        if meta.is_symlink() {
            symlink(fs::read_link(&original)?, &target)?;
        } else if meta.is_dir() {
            fs::create_dir(&target)?;
            bind(&original, &target)?;
            make_read_only(&target)?;
        }
    }

    let home = root.join(job.home.strip_prefix("/").unwrap_or(&job.home));
    fs::create_dir_all(&home)?;
    bind(&session.home(), &home)?;
    let temp = root.join("tmp");
    fs::create_dir(&temp)?;
    fs::set_permissions(session.temp(), Permissions::from_mode(0o1777))?;
    bind(&session.temp(), &temp)?;

    let dev = root.join("dev");
    fs::create_dir(&dev)?;
    for name in DEVICES {
        File::create(dev.join(name))?;
        bind(&Path::new("/dev").join(name), &dev.join(name))?;
    }
    fs::create_dir(dev.join("shm"))?;
    fs::set_permissions(dev.join("shm"), Permissions::from_mode(0o1777))?;
    fs::create_dir(dev.join("pts"))?;
    let options = Some("newinstance,ptmxmode=0666,mode=620");
    mount(Some("devpts"), &dev.join("pts"), Some("devpts"), libc::MS_NOSUID | libc::MS_NOEXEC, options)?;
    symlink("pts/ptmx", dev.join("ptmx"))?;
    for (name, target) in [("fd", "/proc/self/fd"), ("stdin", "fd/0"), ("stdout", "fd/1"), ("stderr", "fd/2")] {
        symlink(target, dev.join(name))?;
    }
    fs::create_dir(root.join("proc"))?;
    fs::create_dir(root.join("run"))?;

    // Often a link into /run, which is not shared.
    if job.network
        && let Ok(resolver) = fs::canonicalize("/etc/resolv.conf")
        && let Ok(inside) = resolver.strip_prefix("/run")
    {
        let target = root.join("run").join(inside);
        if let Some(folder) = target.parent() {
            fs::create_dir_all(folder)?;
        }
        fs::write(target, fs::read(&resolver)?)?;
    }
    Ok(())
}

/// System folders belong to the real root, which has no place in the sandbox, so nothing could be
/// written there. A folder of the same name in the overlay takes over, owned by the user.
fn make_writable(lower: &Path, upper: &Path, depth: usize) -> io::Result<()> {
    let mode = fs::symlink_metadata(lower)?.permissions().mode();
    fs::create_dir(upper)?;
    fs::set_permissions(upper, Permissions::from_mode(mode & 0o1777 | 0o700))?;
    // Large, and nobody installs into them by name.
    let skip = ["/usr/share/doc", "/usr/src", "/usr/lib/modules"];
    if depth == 0 || skip.iter().any(|s| lower == Path::new(s)) {
        return Ok(());
    }
    // A folder that cannot be read stays as it is, and out of reach.
    for entry in fs::read_dir(lower).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) && fs::read_dir(entry.path()).is_ok() {
            make_writable(&entry.path(), &upper.join(entry.file_name()), depth - 1)?;
        }
    }
    Ok(())
}

/// Gives the sandbox its own copy of the package database, which dpkg insists on writing to.
/// Times are kept, so only copies that really change end up on the receipt.
fn adopt_files(from: &Path, to: &Path) -> io::Result<()> {
    for entry in fs::read_dir(from).into_iter().flatten().flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() || !to.is_dir() {
            continue;
        }
        let mut copy = File::create(to.join(entry.file_name()))?;
        match File::open(entry.path()) {
            Ok(mut original) => _ = io::copy(&mut original, &mut copy)?,
            // Lock files are private to root, and empty.
            Err(_) if meta.len() == 0 => {}
            Err(_) => {
                fs::remove_file(to.join(entry.file_name()))?;
                continue;
            }
        }
        copy.set_modified(meta.modified()?)?;
    }
    Ok(())
}

/// Process 1 inside: finishes the walls, starts the program and collects whatever it leaves.
fn first_process(root: &Path, job: &Job, status_file: &mut File) -> Result<i32> {
    name_and_tie_to_parent();
    // Without the caller's terminal as its own, the program cannot type into it.
    // SAFETY: a fresh child is never a group leader.
    check(unsafe { libc::setsid() })?;
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    mount(Some("proc"), &root.join("proc"), Some("proc"), flags, None).context("Cannot mount /proc")?;

    let old = root.join("old");
    fs::create_dir(&old)?;
    let (new_c, old_c) = (c_path(root)?, c_path(&old)?);
    // SAFETY: both strings are NUL-terminated and live.
    unsafe {
        check(libc::syscall(libc::SYS_pivot_root, new_c.as_ptr(), old_c.as_ptr()) as i32)?;
        std::env::set_current_dir("/")?;
        check(libc::umount2(c"/old".as_ptr(), libc::MNT_DETACH))?;
        fs::remove_dir("/old")?;
        // The status and error files must not reach the program.
        check(libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) as i32)?;
    }
    drop_rights()?;

    let program = OsStr::from_bytes(&job.program);
    let mut command = Command::new(program);
    command
        .args(job.args.iter().map(|a| OsStr::from_bytes(a)))
        .current_dir(job.home.join(WORK))
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", &job.home)
        .env("USER", "root")
        .env("LOGNAME", "root")
        .env("LANG", "C.UTF-8")
        .env("TERM", "xterm-256color");
    let main = command.spawn().with_context(|| format!("Cannot start {}", program.display()))?.id() as i32;
    loop {
        let mut status = 0;
        // SAFETY: `status` is live.
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid == main {
            let ended = std::os::unix::process::ExitStatusExt::from_raw(status);
            writeln!(status_file, "{}", code(ended))?;
        } else if pid == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            return Ok(0);
        }
    }
}

/// Keeps only the rights an install script needs, for good.
fn drop_rights() -> Result<()> {
    // CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_FSETID, CAP_SETGID, CAP_SETUID
    const KEPT: [i32; 6] = [0, 1, 3, 4, 6, 7];
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    let kept = KEPT.iter().fold(0u32, |all, cap| all | 1 << cap);
    // Effective, permitted and inheritable, low word then high word.
    let sets = [[kept; 3], [0; 3]];
    let header = Header { version: 0x2008_0522, pid: 0 };
    // SAFETY: plain numbers, and structures in the layout the kernel defines for this version.
    unsafe {
        for cap in (0..64).filter(|c| !KEPT.contains(c)) {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) == -1 {
                // Past the last capability this kernel knows.
                break;
            }
        }
        check(libc::syscall(libc::SYS_capset, &raw const header, sets.as_ptr()) as i32)?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
    }
    block_outside_sockets();
    filter_system_calls()
}

/// Abstract sockets, such as the one of the X server, ignore the file system. Newer kernels
/// (6.12) can block them; on older ones this does nothing.
fn block_outside_sockets() {
    const VERSION_FLAG: u32 = 1;
    const SCOPE_ABSTRACT_SOCKET_AND_SIGNAL: u64 = 0b11;
    // struct landlock_ruleset_attr: file rights, network rights, scopes.
    let rules = [0u64, 0, SCOPE_ABSTRACT_SOCKET_AND_SIGNAL];
    // SAFETY: the structure is live and passed with its size; the descriptor is ours.
    unsafe {
        let version = libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<u64>(), 0usize, VERSION_FLAG);
        if version < 6 {
            return;
        }
        let set = libc::syscall(libc::SYS_landlock_create_ruleset, rules.as_ptr(), size_of_val(&rules), 0u32) as i32;
        if set >= 0 {
            libc::syscall(libc::SYS_landlock_restrict_self, set, 0u32);
            libc::close(set);
        }
    }
}

/// Refuses calls that reach things namespaces do not separate, such as the user's keyring, and
/// rarely needed ones with a history of kernel bugs.
fn filter_system_calls() -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    const ARCHITECTURE: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const ARCHITECTURE: u32 = 0xC000_00B7;
    /// On x86-64, a second numbering of the same calls starts here.
    const X32: u32 = 0x4000_0000;
    const REFUSED: [libc::c_long; 13] = [
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_mount,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_kexec_load,
        libc::SYS_init_module,
    ];
    let load = |offset| libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: offset,
    };
    let jump = |test, k, jt, jf| libc::sock_filter { code: (libc::BPF_JMP | test | libc::BPF_K) as u16, jt, jf, k };
    let answer = |k| libc::sock_filter { code: (libc::BPF_RET | libc::BPF_K) as u16, jt: 0, jf: 0, k };

    let count = REFUSED.len() as u8;
    // seccomp_data holds the call number at 0 and the architecture at 4.
    let mut filter =
        vec![load(4), jump(libc::BPF_JEQ, ARCHITECTURE, 0, count + 3), load(0), jump(libc::BPF_JGE, X32, count + 1, 0)];
    for (n, call) in REFUSED.iter().enumerate() {
        filter.push(jump(libc::BPF_JEQ, *call as u32, count - n as u8, 0));
    }
    filter.push(answer(libc::SECCOMP_RET_ALLOW));
    filter.push(answer(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
    let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_mut_ptr() };
    // SAFETY: the program and its instructions are live, and the kernel copies them.
    check(unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &raw const program) })
        .context("Cannot limit system calls")
}

fn check(result: i32) -> Result<()> {
    if result == -1 { Err(io::Error::last_os_error().into()) } else { Ok(()) }
}

fn c_path(path: &Path) -> Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

/// Overlay options are separated by commas and colons.
fn escape(path: &Path) -> String {
    let mut out = String::new();
    for c in path.to_string_lossy().chars() {
        if matches!(c, ',' | ':' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn mount(
    source: Option<&str>,
    target: &Path,
    kind: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<()> {
    let text = |t: Option<&str>| t.map(CString::new).transpose();
    let (source, kind, data) = (text(source)?, text(kind)?, text(data)?);
    let target_c = c_path(target)?;
    let pointer = |t: &Option<CString>| t.as_ref().map_or(std::ptr::null(), |t| t.as_ptr());
    // SAFETY: every pointer is null or a live NUL-terminated string.
    check(unsafe { libc::mount(pointer(&source), target_c.as_ptr(), pointer(&kind), flags, pointer(&data).cast()) })
        .with_context(|| format!("Cannot mount {}", target.display()))
}

fn bind(from: &Path, to: &Path) -> Result<()> {
    let from = from.to_str().context("The path is not valid UTF-8")?;
    mount(Some(from), to, None, libc::MS_BIND | libc::MS_REC, None)
}

/// Unlike a remount, this covers mounts further down as well.
fn make_read_only(folder: &Path) -> Result<()> {
    const AT_RECURSIVE: libc::c_int = 0x8000;
    // struct mount_attr: flags to set, flags to clear, propagation, user namespace.
    let attributes = [1u64, 0, 0, 0];
    let folder = c_path(folder)?;
    // SAFETY: the path is NUL-terminated and the structure is passed with its size.
    check(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            folder.as_ptr(),
            AT_RECURSIVE,
            attributes.as_ptr(),
            size_of_val(&attributes),
        ) as i32
    })
}
