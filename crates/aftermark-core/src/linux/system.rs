//! On Linux, system settings are files, so changes to them are read off the file changes.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::system::{State, SystemChange, SystemKind};
use crate::{Change, FileChange, FileKind};

const FOLDERS: [(&str, SystemKind); 12] = [
    ("/etc/init.d", SystemKind::Service),
    ("/etc/xdg/autostart", SystemKind::Startup),
    ("/etc/cron.d", SystemKind::Task),
    ("/etc/cron.hourly", SystemKind::Task),
    ("/etc/cron.daily", SystemKind::Task),
    ("/var/spool/cron", SystemKind::Task),
    ("/etc/sudoers.d", SystemKind::Privileged),
    ("/usr/local/share/ca-certificates", SystemKind::Certificate),
    ("/etc/pki/ca-trust/source/anchors", SystemKind::Certificate),
    ("/etc/ca-certificates/trust-source/anchors", SystemKind::Certificate),
    ("/etc/modules-load.d", SystemKind::Driver),
    ("/etc/profile.d", SystemKind::Shell),
];
const FILES: [(&str, SystemKind); 9] = [
    ("/etc/hosts", SystemKind::Hosts),
    ("/etc/crontab", SystemKind::Task),
    ("/etc/sudoers", SystemKind::Privileged),
    ("/etc/ld.so.preload", SystemKind::Shell),
    ("/etc/environment", SystemKind::Shell),
    ("/etc/profile", SystemKind::Shell),
    ("/etc/bash.bashrc", SystemKind::Shell),
    ("/etc/bashrc", SystemKind::Shell),
    ("/etc/zsh/zshenv", SystemKind::Shell),
];
const HOME_FILES: [&str; 8] =
    [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zshenv", ".zprofile", ".xprofile", ".config/fish/config.fish"];

pub(crate) fn read() -> State {
    State::new()
}

/// `locate` says where a changed file can be found now, which differs for the sandbox.
pub(crate) fn derive(files: &[FileChange], locate: impl Fn(&str) -> PathBuf) -> Vec<SystemChange> {
    let home = dirs::home_dir().unwrap_or_default();
    let mut out: Vec<SystemChange> = files
        .iter()
        .filter(|f| f.kind != FileKind::Folder)
        .filter_map(|f| {
            let (kind, name) = classify(Path::new(&f.path), &home).or_else(|| {
                let grants_root = f.kind == FileKind::File
                    && f.change != Change::Removed
                    && fs::symlink_metadata(locate(&f.path)).is_ok_and(|m| m.permissions().mode() & 0o6000 != 0);
                grants_root.then(|| (SystemKind::Privileged, f.path.clone()))
            })?;
            Some(SystemChange { kind, change: f.change, name, detail: None })
        })
        .collect();
    out.sort_by_key(|c| c.kind);
    out
}

fn classify(path: &Path, home: &Path) -> Option<(SystemKind, String)> {
    let full = || path.to_string_lossy().into_owned();
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
    if let Some((_, kind)) = FILES.iter().find(|(p, _)| path == Path::new(p)) {
        return Some((*kind, full()));
    }
    if let Some((_, kind)) = FOLDERS.iter().find(|(p, _)| path.starts_with(p)) {
        return Some((*kind, full()));
    }
    if HOME_FILES.iter().any(|f| path == home.join(f)) {
        return Some((SystemKind::Shell, full()));
    }
    if path.starts_with(home.join(".config/autostart")) {
        return Some((SystemKind::Startup, full()));
    }
    if path.components().any(|c| c.as_os_str() == "systemd") {
        match extension {
            "service" | "socket" => return Some((SystemKind::Service, full())),
            "timer" => return Some((SystemKind::Task, full())),
            _ => {}
        }
    }
    if path.starts_with("/usr/lib/modules") && full().contains(".ko") {
        return Some((SystemKind::Driver, full()));
    }
    if path.starts_with("/var/lib/dpkg/info") && extension == "list" {
        return Some((SystemKind::Program, path.file_stem()?.to_string_lossy().into_owned()));
    }
    if path.starts_with("/var/lib/pacman/local") && path.file_name()? == "desc" {
        return Some((SystemKind::Program, path.parent()?.file_name()?.to_string_lossy().into_owned()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_files_are_recognized() {
        let kind = |p: &str| classify(Path::new(p), Path::new("/home/a")).map(|c| c.0);
        assert_eq!(kind("/etc/systemd/system/x.service"), Some(SystemKind::Service));
        assert_eq!(kind("/home/a/.config/systemd/user/x.timer"), Some(SystemKind::Task));
        assert_eq!(kind("/home/a/.bashrc"), Some(SystemKind::Shell));
        assert_eq!(kind("/home/b/.bashrc"), None);
        assert_eq!(kind("/etc/sudoers.d/x"), Some(SystemKind::Privileged));
        assert_eq!(kind("/usr/share/doc/x"), None);
        assert_eq!(classify(Path::new("/var/lib/dpkg/info/curl.list"), Path::new("/")).unwrap().1, "curl");
    }
}
