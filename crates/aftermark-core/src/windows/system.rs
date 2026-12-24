//! Reads settings from the registry.

use std::path::PathBuf;

use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::{HKEY, RegKey};

use crate::FileChange;
use crate::system::{Item, State, SystemChange, SystemKind};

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
const CERTIFICATES_KEY: &str = r"Software\Microsoft\SystemCertificates\Root\Certificates";
const FIREWALL_KEY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
/// Readable by administrators only.
const EXCLUSIONS_KEY: &str = r"SOFTWARE\Microsoft\Windows Defender\Exclusions";
const PROXY_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const MACHINE_ENV_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

pub(crate) fn read() -> State {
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
        if let Some(store) = open(hive, CERTIFICATES_KEY) {
            for thumbprint in store.enum_keys().flatten() {
                let location = format!("{hive_name}\\{thumbprint}");
                insert(&mut state, SystemKind::Certificate, location, thumbprint, String::new());
            }
        }
        for (name, value) in values(hive, PROXY_KEY) {
            if ["ProxyEnable", "ProxyServer", "AutoConfigURL"].contains(&name.as_str()) {
                insert(&mut state, SystemKind::Proxy, format!("{hive_name}\\{name}"), name, value);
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

    for (id, rule) in values(HKEY_LOCAL_MACHINE, FIREWALL_KEY) {
        let field = |name: &str| rule.split('|').find_map(|part| part.strip_prefix(name)).map(str::to_owned);
        // Built-in rules name a string resource, which says less than the program path.
        let name = field("Name=").filter(|n| !n.starts_with('@')).or_else(|| field("App="));
        insert(&mut state, SystemKind::Firewall, id.clone(), name.unwrap_or(id), rule);
    }
    for list in ["Paths", "Processes", "Extensions"] {
        for (name, _) in values(HKEY_LOCAL_MACHINE, &format!("{EXCLUSIONS_KEY}\\{list}")) {
            insert(&mut state, SystemKind::Exclusion, format!("{list}\\{name}"), name, String::new());
        }
    }
    if let Some(windows) = std::env::var_os("SystemRoot")
        && let Ok(hosts) = std::fs::read(std::path::Path::new(&windows).join(r"System32\drivers\etc\hosts"))
    {
        let content = String::from_utf8_lossy(&hosts).into_owned();
        insert(&mut state, SystemKind::Hosts, "hosts".into(), "hosts".into(), content);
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

/// Windows keeps these settings in the registry, not in files.
pub(crate) fn derive(_: &[FileChange], _: impl Fn(&str) -> PathBuf) -> Vec<SystemChange> {
    Vec::new()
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
