//! Moves the files a run added into quarantine, and back. Nothing is deleted.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::scan::modified_nanos;
use crate::system::SystemKind;
use crate::{Change, FileKind, Receipt, store};

#[derive(Debug, Default)]
pub struct Plan {
    pub files: Vec<String>,
    pub bytes: u64,
    /// Folders the run created, removed afterwards if they end up empty.
    pub folders: Vec<String>,
    /// Added files that stay put, with the reason.
    pub kept: Vec<(String, &'static str)>,
    /// Installed parts that would be left pointing at missing files.
    pub installed: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Report {
    pub moved: usize,
    pub failed: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    /// File `n` is stored under the name `n`.
    files: Vec<String>,
    folders: Vec<String>,
}

/// Works out what an undo would do. `all` includes loose files in shared folders,
/// which another program may have written.
pub fn plan(receipt: &Receipt, all: bool) -> Plan {
    let mut plan = Plan::default();
    if receipt.sandboxed {
        return plan;
    }
    for f in receipt.files.iter().filter(|f| f.change == Change::Added) {
        match f.kind {
            FileKind::Folder => plan.folders.push(f.path.clone()),
            FileKind::Link => plan.kept.push((f.path.clone(), "is a link")),
            FileKind::File if !f.likely_ours && !all => {
                plan.kept.push((f.path.clone(), "is in a shared folder, so another program may own it"));
            }
            FileKind::File => match fs::symlink_metadata(&f.path) {
                Ok(m) if m.is_file() && m.len() == f.size && modified_nanos(&m) == f.modified => {
                    plan.bytes += f.size;
                    plan.files.push(f.path.clone());
                }
                Ok(_) => plan.kept.push((f.path.clone(), "changed after the run")),
                Err(_) => plan.kept.push((f.path.clone(), "is already gone")),
            },
        }
    }
    plan.installed = receipt
        .system
        .iter()
        .filter(|s| {
            s.change == Change::Added
                && matches!(s.kind, SystemKind::Program | SystemKind::Service | SystemKind::Driver)
        })
        .map(|s| s.name.clone())
        .collect();
    plan
}

fn quarantine(id: u32) -> Result<PathBuf> {
    Ok(store::home()?.join("quarantine").join(format!("{id:04}")))
}

pub fn is_undone(id: u32) -> bool {
    quarantine(id).is_ok_and(|q| q.join("manifest.json").is_file())
}

pub fn apply(id: u32, plan: &Plan) -> Result<Report> {
    if is_undone(id) {
        bail!("Receipt {id} is already undone. Restore it first");
    }
    if plan.files.is_empty() {
        bail!("Receipt {id} has no files to move");
    }
    let folder = quarantine(id)?;
    fs::create_dir_all(&folder).context("Cannot create the quarantine folder")?;
    // Written before the first move, so an interrupted undo can still be restored.
    let manifest = Manifest { files: plan.files.clone(), folders: plan.folders.clone() };
    fs::write(folder.join("manifest.json"), serde_json::to_vec(&manifest)?)?;

    let mut report = Report::default();
    for (n, path) in plan.files.iter().enumerate() {
        match move_file(Path::new(path), &folder.join(n.to_string())) {
            Ok(()) => report.moved += 1,
            Err(e) => report.failed.push((path.clone(), e.to_string())),
        }
    }
    let mut folders: Vec<_> = plan.folders.iter().collect();
    folders.sort_by_key(|f| std::cmp::Reverse(f.len()));
    for f in folders {
        // Fails on a folder that still holds something, which is the point.
        let _ = fs::remove_dir(f);
    }
    if report.moved == 0 {
        fs::remove_dir_all(&folder)?;
    }
    Ok(report)
}

pub fn restore(id: u32) -> Result<Report> {
    let folder = quarantine(id)?;
    let manifest_path = folder.join("manifest.json");
    let manifest = fs::read(&manifest_path).with_context(|| format!("Receipt {id} has nothing in quarantine"))?;
    let manifest: Manifest = serde_json::from_slice(&manifest)?;

    let mut report = Report::default();
    for f in &manifest.folders {
        if let Err(e) = fs::create_dir_all(f) {
            report.failed.push((f.clone(), e.to_string()));
        }
    }
    for (n, path) in manifest.files.iter().enumerate() {
        let stored = folder.join(n.to_string());
        if !stored.exists() {
            continue;
        }
        let target = Path::new(path);
        let result = if target.exists() {
            Err(io::Error::new(io::ErrorKind::AlreadyExists, "a newer file is in its place"))
        } else {
            target.parent().map_or(Ok(()), fs::create_dir_all).and_then(|()| move_file(&stored, target))
        };
        match result {
            Ok(()) => report.moved += 1,
            Err(e) => report.failed.push((path.clone(), e.to_string())),
        }
    }
    // Whatever could not go back stays in quarantine for another try.
    if report.failed.is_empty() {
        fs::remove_file(&manifest_path)?;
        fs::remove_dir(&folder)?;
    }
    Ok(report)
}

fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {
            fs::copy(from, to)?;
            fs::remove_file(from).inspect_err(|_| {
                let _ = fs::remove_file(to);
            })
        }
        other => other,
    }
}
