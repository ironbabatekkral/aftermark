//! Where Linux programs install themselves.

use std::path::PathBuf;

use crate::places::Root;
use crate::store;

const SYSTEM: [&str; 6] = ["/usr", "/opt", "/etc", "/var/lib/dpkg/info", "/var/lib/pacman/local", "/var/spool/cron"];

/// Browser profiles and desktop bookkeeping that change constantly on an idle computer.
const NOISY_CONFIG: [&str; 7] =
    ["google-chrome", "chromium", "BraveSoftware", "microsoft-edge", "dconf", "pulse", "ibus"];
const NOISY_LOCAL: [&str; 6] =
    ["state", "share/Trash", "share/gvfs-metadata", "share/baloo", "share/tracker", "share/flatpak/repo"];

/// Folders to look at, and folders to leave out.
pub(crate) fn standard() -> anyhow::Result<(Vec<Root>, Vec<PathBuf>)> {
    let mut roots: Vec<Root> = SYSTEM.iter().map(|p| Root { path: p.into(), shallow: false }).collect();
    let mut skip = vec![std::env::temp_dir(), store::home()?];
    if let Some(home) = dirs::home_dir() {
        let (config, local) = (home.join(".config"), home.join(".local"));
        skip.extend(NOISY_CONFIG.iter().map(|n| config.join(n)));
        skip.extend(NOISY_LOCAL.iter().map(|n| local.join(n)));
        roots.extend([config, local].into_iter().chain(dirs::desktop_dir()).map(|path| Root { path, shallow: false }));
        roots.push(Root { path: home, shallow: true });
    }
    Ok((roots, skip))
}
