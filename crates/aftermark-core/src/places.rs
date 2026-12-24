//! Which folders are looked at, and which noisy ones are left out.

use std::path::{Path, PathBuf};

use crate::store;

#[derive(Debug, Clone)]
pub struct Root {
    pub path: PathBuf,
    /// Look at the direct children only.
    pub shallow: bool,
}

#[derive(Debug, Clone)]
pub struct Places {
    pub roots: Vec<Root>,
    /// Folders the user asked for by name.
    pub named: Vec<PathBuf>,
    pub skip: Vec<PathBuf>,
}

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

impl Places {
    /// The usual install locations, plus any folders in `named`.
    pub fn standard(named: &[PathBuf]) -> anyhow::Result<Self> {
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
        Self::build(roots, named, skip)
    }

    /// Only the given folders.
    pub fn only(named: &[PathBuf]) -> anyhow::Result<Self> {
        Self::build(Vec::new(), named, vec![store::home()?])
    }

    fn build(mut roots: Vec<Root>, named: &[PathBuf], skip: Vec<PathBuf>) -> anyhow::Result<Self> {
        let named = named.iter().map(|p| normalize(p)).collect::<anyhow::Result<Vec<_>>>()?;
        let skip = skip.iter().map(|p| normalize(p)).collect::<anyhow::Result<Vec<_>>>()?;
        roots.extend(named.iter().map(|path| Root { path: path.clone(), shallow: false }));

        // Shorter paths first, so a folder is dropped when an earlier one already covers it.
        roots.sort_by_key(|r| (r.shallow, r.path.as_os_str().len()));
        let mut kept: Vec<Root> = Vec::new();
        for root in roots {
            let covered = kept.iter().any(|k| {
                within(&root.path, &k.path)
                    && !skip.iter().any(|s| within(s, &k.path) && s != &k.path && within(&root.path, s))
            });
            if !covered {
                kept.push(root);
            }
        }
        Ok(Self { roots: kept, named, skip })
    }

    pub fn is_named(&self, path: &Path) -> bool {
        self.named.iter().any(|n| within(path, n))
    }
}

fn normalize(path: &Path) -> anyhow::Result<PathBuf> {
    Ok(std::path::absolute(path)?.components().collect())
}

pub fn same(a: &Path, b: &Path) -> bool {
    a.as_os_str().len() == b.as_os_str().len() && a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

fn within(path: &Path, base: &Path) -> bool {
    path.ancestors().any(|a| same(a, base))
}
