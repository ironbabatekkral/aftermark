//! Runs a program cut off from the user's files and settings, in a place that is deleted afterwards.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;

use crate::runner::{Control, Phase};
use crate::{Receipt, os};

pub struct Request {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub title: Option<String>,
    pub network: bool,
    /// A folder whose contents are copied in and become the working folder.
    pub bring: Option<PathBuf>,
    pub child_grace: Option<Duration>,
}

pub fn run(request: &Request, control: &Control, on_phase: impl FnMut(Phase)) -> Result<Receipt> {
    os::sandbox::run(request, control, on_phase)
}

/// Must be the first thing `main` does. On Linux the sandbox starts this same program again to
/// set itself up, and then this never returns.
pub fn enter_if_asked() {
    #[cfg(target_os = "linux")]
    os::sandbox::enter_if_asked();
}
