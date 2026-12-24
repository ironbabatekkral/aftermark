//! Points out the parts of a receipt that deserve a second look.
//!
//! These are plain rules, not malware detection. Many honest programs trigger some of them.

use std::collections::BTreeSet;

use crate::system::SystemKind;
use crate::{Change, Receipt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Few programs have a good reason to do this.
    Warning,
    /// Common, but worth knowing about.
    Caution,
    Info,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Self::Warning => "Warning",
            Self::Caution => "Check",
            Self::Info => "Info",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub level: Level,
    pub title: &'static str,
    pub why: &'static str,
    /// What triggered it.
    pub items: Vec<String>,
}

pub const NO_FINDINGS: &str = "No known warning signs. That does not prove the program is safe.";

const SYSTEM_RULES: [(SystemKind, Level, &str, &str); 13] = [
    (
        SystemKind::Certificate,
        Level::Warning,
        "Changed trusted root certificates",
        "Whoever holds a trusted root certificate can pose as any website or software publisher.",
    ),
    (
        SystemKind::Exclusion,
        Level::Warning,
        "Changed Windows Defender exclusions",
        "Windows Defender does not scan excluded items.",
    ),
    (
        SystemKind::Privileged,
        Level::Warning,
        "Changed who can act as root",
        "Setuid programs and sudo rules let ordinary users run things as root.",
    ),
    (SystemKind::Hosts, Level::Warning, "Changed the hosts file", "It can send web addresses to a different server."),
    (SystemKind::Proxy, Level::Warning, "Changed proxy settings", "Web traffic can pass through another server."),
    (SystemKind::Driver, Level::Warning, "Changed drivers", "Most drivers have full control over the system."),
    (
        SystemKind::Service,
        Level::Caution,
        "Changed services",
        "Services run in the background, often with high rights.",
    ),
    (SystemKind::Startup, Level::Caution, "Changed startup entries", "These start every time you sign in."),
    (
        SystemKind::Shell,
        Level::Caution,
        "Changed shell startup files",
        "Their commands run every time a shell or program starts.",
    ),
    (SystemKind::Task, Level::Caution, "Changed scheduled tasks", "Tasks can start programs without you."),
    (SystemKind::Firewall, Level::Caution, "Changed firewall rules", "Rules decide which programs others can reach."),
    (SystemKind::Path, Level::Info, "Changed PATH", "Decides which program runs when you type a command."),
    (
        SystemKind::Variable,
        Level::Info,
        "Changed environment variables",
        "Other programs read their settings from these.",
    ),
];

/// Built-in tools that installers and malware alike use to change the system.
const ADMIN_TOOLS: [&str; 21] = [
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "reg.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "schtasks.exe",
    "sc.exe",
    "netsh.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "sudo",
    "pkexec",
    "su",
    "systemctl",
    "crontab",
    "modprobe",
    "insmod",
    "iptables",
];

/// Most serious first.
pub fn findings(receipt: &Receipt) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |level, title, why, items: Vec<String>| {
        if !items.is_empty() {
            out.push(Finding { level, title, why, items });
        }
    };

    for (kind, level, title, why) in SYSTEM_RULES {
        let only_removed = receipt.system.iter().filter(|s| s.kind == kind).all(|s| s.change == Change::Removed);
        // Taking something away is rarely an attack, and often another program cleaning up.
        let level = if only_removed && level == Level::Warning { Level::Caution } else { level };
        let items = receipt.system.iter().filter(|s| s.kind == kind).map(|s| {
            let verb = match s.change {
                Change::Added => "Added",
                Change::Modified => "Changed",
                Change::Removed => "Removed",
            };
            format!("{verb} {}", s.name)
        });
        add(level, title, why, items.collect());
    }
    add(
        Level::Caution,
        "No valid signature",
        "Windows cannot tell who made these files. Common for small and open source projects.",
        receipt.unsigned.clone(),
    );

    if let Some(activity) = &receipt.activity {
        let targets = |wanted: &dyn Fn(u16) -> bool| -> Vec<String> {
            let unique: BTreeSet<_> =
                activity.connections.iter().filter(|c| wanted(c.port)).map(|c| c.target()).collect();
            unique.into_iter().collect()
        };
        add(
            Level::Caution,
            "Used an unencrypted connection",
            "Port 80 is plain HTTP. Others on the network can read or change what is sent.",
            targets(&|p| p == 80),
        );
        add(
            Level::Caution,
            "Connected on an unusual port",
            "Most programs use 443. Games, chat and SSH often use others.",
            targets(&|p| !matches!(p, 80 | 443)),
        );
        add(
            Level::Caution,
            "Opened a port to other devices",
            "Devices on your network may be able to connect to it, if the firewall allows.",
            activity.listeners.iter().map(|l| format!("{} on port {}", l.process, l.port)).collect(),
        );
        add(
            Level::Caution,
            "Used admin or script tools",
            "Installers use these too, but they can change almost anything.",
            activity
                .processes
                .iter()
                .filter(|p| ADMIN_TOOLS.iter().any(|t| p.eq_ignore_ascii_case(t)))
                .cloned()
                .collect(),
        );
        add(Level::Info, "Went online", "Aftermark sees the address, not what was sent.", targets(&|p| p == 443));
    }
    out.sort_by_key(|f| f.level);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::{Activity, Connection};
    use crate::system::SystemChange;

    fn receipt(system: Vec<SystemChange>, ports: &[u16]) -> Receipt {
        let connection = |port: &u16| Connection {
            process: "a.exe".into(),
            address: [192, 0, 2, 1].into(),
            port: *port,
            host: None,
        };
        Receipt {
            id: 1,
            title: "a".into(),
            command: Vec::new(),
            started: String::new(),
            duration_ms: 0,
            exit_code: Some(0),
            children_followed: true,
            stopped_early: false,
            watched: Vec::new(),
            unreadable_folders: 0,
            system,
            files: Vec::new(),
            activity: Some(Activity { connections: ports.iter().map(connection).collect(), ..Default::default() }),
            unsigned: Vec::new(),
            sandboxed: false,
        }
    }

    #[test]
    fn a_new_root_certificate_outranks_a_plain_connection() {
        let certificate =
            SystemChange { kind: SystemKind::Certificate, change: Change::Added, name: "AB12".into(), detail: None };
        let found = findings(&receipt(vec![certificate], &[443]));
        assert_eq!(found.iter().map(|f| f.level).collect::<Vec<_>>(), [Level::Warning, Level::Info]);
        assert_eq!(found[0].items, ["Added AB12"]);
    }

    #[test]
    fn a_removed_driver_is_less_alarming_than_a_new_one() {
        let driver = |change| SystemChange { kind: SystemKind::Driver, change, name: "x".into(), detail: None };
        let level = |changes| findings(&receipt(changes, &[]))[0].level;
        assert_eq!(level(vec![driver(Change::Removed)]), Level::Caution);
        assert_eq!(level(vec![driver(Change::Removed), driver(Change::Added)]), Level::Warning);
    }

    #[test]
    fn ports_decide_how_a_connection_is_reported() {
        let found = findings(&receipt(Vec::new(), &[443, 80, 4444]));
        let titles: Vec<_> = found.iter().map(|f| (f.title, f.items[0].as_str())).collect();
        assert_eq!(
            titles,
            [
                ("Used an unencrypted connection", "192.0.2.1:80"),
                ("Connected on an unusual port", "192.0.2.1:4444"),
                ("Went online", "192.0.2.1:443"),
            ]
        );
    }

    #[test]
    fn an_uneventful_run_has_no_findings() {
        assert!(findings(&receipt(Vec::new(), &[])).is_empty());
    }
}
