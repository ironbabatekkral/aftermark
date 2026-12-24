//! Runs a program between two looks at the computer.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::activity::Activity;
use crate::os::{self, process, signature};
use crate::places::Places;
use crate::scan::Scanner;
use crate::{Receipt, diff, store, system};

pub use crate::os::process::is_runnable;

const POLL: Duration = Duration::from_millis(50);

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

pub(crate) struct Outcome {
    pub activity: Activity,
    pub exit_code: Option<i32>,
    pub children_followed: bool,
    pub stopped_early: bool,
}

/// Runs the program and saves a receipt. Nothing is saved when the program cannot start.
pub fn run(request: &Request, control: &Control, mut on_phase: impl FnMut(Phase)) -> Result<Receipt> {
    let (program, args) = process::resolve(&request.program, &request.args)?;

    on_phase(Phase::LookingBefore);
    let scanner = Scanner::new(&request.places);
    let (files_before, system_before) = rayon::join(|| scanner.scan(), system::read);

    on_phase(Phase::Running);
    let started = chrono::Local::now();
    let clock = Instant::now();
    let outcome = process::execute(&program, &args, request, control, &mut on_phase)?;
    let duration_ms = clock.elapsed().as_millis() as u64;

    on_phase(Phase::LookingAfter);
    let (files_after, system_after) = rayon::join(|| scanner.scan(), system::read);
    let files = diff::compare(&request.places, &scanner, &files_before, &files_after);

    // For an .msi the program is msiexec, but the package is what needs a signature.
    let checked = which::which(&request.program)
        .ok()
        .and_then(|p| std::path::absolute(p).ok())
        .unwrap_or_else(|| program.clone());
    let shown = Path::new(&request.program).file_name().unwrap_or(&request.program);
    let mut changes = system::compare(&system_before, &system_after);
    changes.extend(os::system::derive(&files, |path| path.into()));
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
        system: changes,
        unsigned: signature::unsigned(&checked, &files),
        files,
        activity: Some(outcome.activity),
        sandboxed: false,
    };
    store::save_new(&mut receipt)?;
    Ok(receipt)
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
