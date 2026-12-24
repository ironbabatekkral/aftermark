//! Where Windows programs install themselves.

use std::path::PathBuf;

use crate::places::Root;
use crate::store;

/// Browser profiles, caches and Windows bookkeeping that change constantly on an idle PC.
const NOISY_LOCAL: &[&str] = &[
    "Microsoft\\Windows",
    "Microsoft\\Edge\\User Data",
    "Microsoft\\TokenBroker",
    "Packages",
    "Google\\Chrome\\User Data",
    "BraveSoftware\\Brave-Browser\\User Data",
    "Mozilla\\Firefox\\Profiles",
    "ConnectedDevicesPlatform",
    "CrashDumps",
    "D3DSCache",
    "NVIDIA\\DXCache",
];
const NOISY_ROAMING: &[&str] =
    &["Mozilla\\Firefox\\Profiles", "Microsoft\\Windows\\Recent", "Microsoft\\Crypto", "Microsoft\\Protect"];
const NOISY_PROGRAM_DATA: &[&str] = &[
    "Microsoft\\Windows Defender",
    "Microsoft\\Windows\\WER",
    "Microsoft\\Search",
    "Microsoft\\Diagnosis",
    "Packages",
];

/// Folders to look at, and folders to leave out.
pub(crate) fn standard() -> anyhow::Result<(Vec<Root>, Vec<PathBuf>)> {
    let env = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let mut skip = vec![std::env::temp_dir(), store::home()?];
    for (base, noisy) in [
        (dirs::data_local_dir(), NOISY_LOCAL),
        (dirs::data_dir(), NOISY_ROAMING),
        (env("ProgramData"), NOISY_PROGRAM_DATA),
    ] {
        skip.extend(base.iter().flat_map(|b| noisy.iter().map(move |n| b.join(n))));
    }

    let deep = [
        env("ProgramFiles"),
        env("ProgramFiles(x86)"),
        env("ProgramData"),
        dirs::data_local_dir(),
        dirs::data_dir(),
        dirs::desktop_dir(),
        env("PUBLIC").map(|p| p.join("Desktop")),
    ];
    let mut roots: Vec<Root> = deep.into_iter().flatten().map(|path| Root { path, shallow: false }).collect();
    roots.extend(dirs::home_dir().map(|path| Root { path, shallow: true }));
    Ok((roots, skip))
}
