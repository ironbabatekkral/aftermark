//! System settings a program can leave behind: startup entries, services, certificates and so on.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Change;

pub(crate) use crate::os::system::read;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemKind {
    Program,
    Startup,
    Service,
    Driver,
    Task,
    Path,
    Variable,
    Certificate,
    Exclusion,
    Firewall,
    Hosts,
    Proxy,
    /// Setuid programs and sudo rules.
    Privileged,
    /// Files a shell or the loader reads at every start.
    Shell,
}

impl SystemKind {
    pub const ALL: [Self; 14] = [
        Self::Program,
        Self::Privileged,
        Self::Certificate,
        Self::Exclusion,
        Self::Hosts,
        Self::Proxy,
        Self::Driver,
        Self::Service,
        Self::Startup,
        Self::Shell,
        Self::Task,
        Self::Firewall,
        Self::Path,
        Self::Variable,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Program => "Installed programs",
            Self::Startup => "Startup entries",
            Self::Service => "Services",
            Self::Driver => "Drivers",
            Self::Task => "Scheduled tasks",
            Self::Path => "PATH entries",
            Self::Variable => "Env variables",
            Self::Certificate => "Root certificates",
            Self::Exclusion => "Defender exclusions",
            Self::Firewall => "Firewall rules",
            Self::Hosts => "Hosts file",
            Self::Proxy => "Proxy settings",
            Self::Privileged => "Root access",
            Self::Shell => "Shell startup files",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemChange {
    pub kind: SystemKind,
    pub change: Change,
    pub name: String,
    /// Command line, version or rule. Never set for environment variables and proxy settings,
    /// which can hold secrets.
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    pub value: String,
}

/// Keyed by kind and full registry location, so equal names in different places stay apart.
pub type State = BTreeMap<(SystemKind, String), Item>;

pub fn compare(before: &State, after: &State) -> Vec<SystemChange> {
    let describe = |(kind, _): &(SystemKind, String), item: &Item, change| SystemChange {
        kind: *kind,
        change,
        name: item.name.clone(),
        detail: (has_detail(*kind) && !item.value.is_empty()).then(|| item.value.clone()),
    };
    let mut out: Vec<_> = after
        .iter()
        .filter_map(|(key, item)| match before.get(key) {
            None => Some(describe(key, item, Change::Added)),
            Some(old) if old != item => Some(describe(key, item, Change::Modified)),
            Some(_) => None,
        })
        .chain(
            before
                .iter()
                .filter(|(key, _)| !after.contains_key(*key))
                .map(|(key, item)| describe(key, item, Change::Removed)),
        )
        .collect();
    out.sort_by_key(|c| c.kind);
    out
}

fn has_detail(kind: SystemKind) -> bool {
    !matches!(kind, SystemKind::Variable | SystemKind::Proxy | SystemKind::Hosts)
}
