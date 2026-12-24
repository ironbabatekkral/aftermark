//! Snapshots a computer before and after a program runs, and turns the difference into a receipt.

#[cfg(not(any(windows, target_os = "linux")))]
compile_error!("Aftermark supports Windows and Linux.");

#[cfg_attr(windows, path = "windows/mod.rs")]
#[cfg_attr(target_os = "linux", path = "linux/mod.rs")]
mod os;

pub mod activity;
pub mod diff;
pub mod places;
pub mod render;
pub mod risk;
pub mod runner;
pub mod sandbox;
pub mod scan;
pub mod store;
pub mod system;
pub mod undo;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Modified,
    Removed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Folder,
    Link,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChange {
    pub change: Change,
    pub kind: FileKind,
    pub path: String,
    pub size: u64,
    pub old_size: u64,
    /// Nanoseconds since the Unix epoch, used to notice later edits before an undo.
    pub modified: u64,
    /// Sits in a folder the run created or one the user named, so it very likely
    /// belongs to the program and not to something else that was running.
    pub likely_ours: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub id: u32,
    pub title: String,
    pub command: Vec<String>,
    /// Local time, RFC 3339.
    pub started: String,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    /// False when the program ran elevated, so some of its child processes may have been missed.
    pub children_followed: bool,
    /// True when the second look happened while the program was still running.
    pub stopped_early: bool,
    pub watched: Vec<String>,
    pub unreadable_folders: u32,
    pub system: Vec<system::SystemChange>,
    pub files: Vec<FileChange>,
    /// Missing from receipts made before version 0.2.
    #[serde(default)]
    pub activity: Option<activity::Activity>,
    /// Paths of executables without a valid signature.
    #[serde(default)]
    pub unsigned: Vec<String>,
    /// Made in the sandbox, whose files are gone, so there is nothing to undo or open.
    #[serde(default)]
    pub sandboxed: bool,
}

impl Receipt {
    /// Number of files (not folders) with this change, and their size in bytes.
    pub fn count(&self, change: Change) -> (usize, u64) {
        self.files
            .iter()
            .filter(|f| f.change == change && f.kind == FileKind::File)
            .fold((0, 0), |(n, bytes), f| (n + 1, bytes + if change == Change::Removed { f.old_size } else { f.size }))
    }

    pub fn disk_delta(&self) -> i128 {
        self.files.iter().map(|f| f.size as i128 - f.old_size as i128).sum()
    }
}
