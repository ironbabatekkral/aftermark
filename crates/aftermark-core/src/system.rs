//! Startup entries, services, tasks, installed programs and environment variables.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::{HKEY, RegKey};

use crate::Change;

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
}

impl SystemKind {
    pub const ALL: [Self; 7] =
        [Self::Program, Self::Startup, Self::Service, Self::Driver, Self::Task, Self::Path, Self::Variable];

    pub fn label(self) -> &'static str {
        match self {
            Self::Program => "Installed programs",
            Self::Startup => "Startup entries",
            Self::Service => "Services",
            Self::Driver => "Drivers",
            Self::Task => "Scheduled tasks",
            Self::Path => "PATH entries",
            Self::Variable => "Env variables",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemChange {
    pub kind: SystemKind,
    pub change: Change,
    pub name: String,
    /// Command line or version. Never set for environment variables, which can hold secrets.
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    pub value: String,
}

/// Keyed by kind and full registry location, so equal names in different places stay apart.
pub type State = BTreeMap<(SystemKind, String), Item>;

const RUN_KEYS: [&str; 4] = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
];
const UNINSTALL_KEYS: [&str; 2] = [
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];
const SERVICES_KEY: &str = r"SYSTEM\CurrentControlSet\Services";
const TASKS_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";
const MACHINE_ENV_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

pub fn read() -> State {
    let mut state = State::new();
    let hives = [("HKCU", HKEY_CURRENT_USER), ("HKLM", HKEY_LOCAL_MACHINE)];

    for (hive_name, hive) in hives {
        for key in RUN_KEYS {
            for (name, value) in values(hive, key) {
                insert(&mut state, SystemKind::Startup, format!("{hive_name}\\{key}\\{name}"), name, value);
            }
        }
        for key in UNINSTALL_KEYS {
            let Some(parent) = open(hive, key) else { continue };
            for sub in parent.enum_keys().flatten() {
                let Ok(entry) = parent.open_subkey_with_flags(&sub, KEY_READ) else { continue };
                let Ok(name) = entry.get_value::<String, _>("DisplayName") else { continue };
                let version = entry.get_value::<String, _>("DisplayVersion").unwrap_or_default();
                insert(&mut state, SystemKind::Program, format!("{hive_name}\\{key}\\{sub}"), name, version);
            }
        }
        let env_key = if hive == HKEY_CURRENT_USER { "Environment" } else { MACHINE_ENV_KEY };
        for (name, value) in values(hive, env_key) {
            if name.eq_ignore_ascii_case("Path") {
                for part in value.split(';').filter(|p| !p.is_empty()) {
                    insert(&mut state, SystemKind::Path, format!("{hive_name}\\{part}"), part.into(), String::new());
                }
            } else {
                insert(&mut state, SystemKind::Variable, format!("{hive_name}\\{name}"), name, value);
            }
        }
    }

    if let Some(services) = open(HKEY_LOCAL_MACHINE, SERVICES_KEY) {
        for name in services.enum_keys().flatten() {
            let Ok(key) = services.open_subkey_with_flags(&name, KEY_READ) else { continue };
            let Ok(service_type) = key.get_value::<u32, _>("Type") else { continue };
            let image = key.get_value::<String, _>("ImagePath").unwrap_or_default();
            // SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER
            let kind = if service_type & 0b11 != 0 { SystemKind::Driver } else { SystemKind::Service };
            insert(&mut state, kind, name.clone(), name, image);
        }
    }
    if let Some(tree) = open(HKEY_LOCAL_MACHINE, TASKS_KEY) {
        tasks(&tree, "", &mut state);
    }
    state
}

pub fn compare(before: &State, after: &State) -> Vec<SystemChange> {
    let describe = |(kind, _): &(SystemKind, String), item: &Item, change| SystemChange {
        kind: *kind,
        change,
        name: item.name.clone(),
        detail: (*kind != SystemKind::Variable && !item.value.is_empty()).then(|| item.value.clone()),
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

fn insert(state: &mut State, kind: SystemKind, location: String, name: String, value: String) {
    state.insert((kind, location), Item { name, value });
}

fn open(hive: HKEY, path: &str) -> Option<RegKey> {
    RegKey::predef(hive).open_subkey_with_flags(path, KEY_READ).ok()
}

fn values(hive: HKEY, path: &str) -> Vec<(String, String)> {
    open(hive, path)
        .map(|key| key.enum_values().flatten().map(|(name, value)| (name, value.to_string())).collect())
        .unwrap_or_default()
}

/// Tasks carry an `Id` value; keys without one are folders.
fn tasks(key: &RegKey, path: &str, state: &mut State) {
    for name in key.enum_keys().flatten() {
        let Ok(child) = key.open_subkey_with_flags(&name, KEY_READ) else { continue };
        let full = format!("{path}\\{name}");
        if child.get_raw_value("Id").is_ok() {
            insert(state, SystemKind::Task, full.clone(), full.clone(), String::new());
        }
        tasks(&child, &full, state);
    }
}
