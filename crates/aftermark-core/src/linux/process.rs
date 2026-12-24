//! Starting programs and keeping track of what they start.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use anyhow::{Context, Result};

use super::net::is_visible;
use crate::activity::{Family, Watcher};
use crate::runner::{Control, Outcome, Phase, Request, wait};

/// Whether the desktop app should offer to run this file.
pub fn is_runnable(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

pub(crate) fn resolve(program: &OsStr, args: &[OsString]) -> Result<(PathBuf, Vec<OsString>)> {
    let path = which::which(program).with_context(|| {
        format!("Cannot find a program called {}. A downloaded file may need chmod +x first", program.display())
    })?;
    Ok((path, args.to_vec()))
}

pub(crate) fn execute(
    program: &Path,
    args: &[OsString],
    request: &Request,
    control: &Control,
    on_phase: &mut impl FnMut(Phase),
) -> Result<Outcome> {
    // Orphans are handed to us instead of init, so a program cannot hide by detaching.
    // SAFETY: only sets a flag on this process.
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) };
    let mut family = Family::new(Some(std::process::id()));
    let mut watcher = Watcher::new();
    let mut command = Command::new(program);
    command.args(args);
    if let Some(folder) = &request.folder {
        command.current_dir(folder);
    }
    let mut child = command.spawn().with_context(|| format!("Cannot start {}", program.display()))?;
    family.add(child.id());

    let mut exit_code = None;
    let mut children_followed = true;
    let stopped_early = wait(request.child_grace, control, on_phase, |exited| {
        if !*exited && let Some(status) = child.try_wait()? {
            exit_code = Some(code(status));
            *exited = true;
        }
        let alive = family.alive();
        watcher.look(&alive);
        children_followed &= alive.iter().all(|pid| is_visible(*pid));
        if *exited {
            collect_orphans();
        }
        Ok(!alive.is_empty())
    })?;
    Ok(Outcome { activity: watcher.finish(), exit_code, children_followed, stopped_early })
}

/// Clears finished processes that were handed to us. Only safe once our own child is collected.
fn collect_orphans() {
    // SAFETY: does not touch memory, and never blocks.
    while unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } > 0 {}
}

/// The shell's convention for a program that a signal ended.
pub(crate) fn code(status: ExitStatus) -> i32 {
    status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}
