//! What the program's processes did while running: which ones there were and who they talked to.
//!
//! This samples the system's own connection table, so it needs no driver or administrator rights,
//! but a connection that opens and closes between two samples is missed.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::os::net::{cached_addresses, cached_names, is_helper, processes, reverse_name, tcp_rows};

const DNS_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub process: String,
    pub address: IpAddr,
    pub port: u16,
    /// Best guess, from the DNS cache or a reverse lookup. Several names can share one address.
    pub host: Option<String>,
}

impl Connection {
    pub fn target(&self) -> String {
        match (&self.host, self.address) {
            (Some(host), _) => format!("{host}:{}", self.port),
            (None, IpAddr::V6(ip)) => format!("[{ip}]:{}", self.port),
            (None, ip) => format!("{ip}:{}", self.port),
        }
    }
}

/// A port opened to other machines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    pub process: String,
    pub port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Activity {
    /// Executable names, in the order they were first seen.
    pub processes: Vec<String>,
    pub connections: Vec<Connection>,
    pub listeners: Vec<Listener>,
}

impl Activity {
    pub fn unnamed(&self) -> usize {
        self.connections.iter().filter(|c| c.host.is_none()).count()
    }

    /// Asks DNS who the unnamed addresses belong to and returns how many got a name.
    /// This goes online, so call it only when the user asks. It can take several seconds.
    pub fn look_up_names(&mut self) -> usize {
        self.connections
            .par_iter_mut()
            .filter(|c| c.host.is_none())
            .map(|c| {
                c.host = reverse_name(c.address);
                usize::from(c.host.is_some())
            })
            .sum()
    }
}

pub(crate) struct Process {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
}

pub(crate) struct TcpRow {
    pub pid: u32,
    pub listening: bool,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
}

/// Finds the descendants of a process by looking at parents again and again.
pub(crate) struct Family {
    known: HashSet<u32>,
    already_running: HashSet<u32>,
    /// A process that orphans of the family are handed to.
    adopter: Option<u32>,
}

impl Family {
    /// Call before the first member starts.
    pub fn new(adopter: Option<u32>) -> Self {
        Self { known: HashSet::new(), already_running: processes().iter().map(|p| p.pid).collect(), adopter }
    }

    pub fn add(&mut self, pid: u32) {
        self.known.insert(pid);
    }

    /// Members that are alive now.
    pub fn alive(&mut self) -> HashSet<u32> {
        let now = processes();
        loop {
            let before = self.known.len();
            for p in &now {
                let related = self.known.contains(&p.parent) || self.adopter == Some(p.parent);
                if related && !self.already_running.contains(&p.pid) {
                    self.known.insert(p.pid);
                }
            }
            if self.known.len() == before {
                break;
            }
        }
        now.iter().map(|p| p.pid).filter(|pid| self.known.contains(pid)).collect()
    }
}

pub(crate) struct Watcher {
    names: HashMap<u32, String>,
    known_before: HashSet<String>,
    activity: Activity,
    last_dns: Option<Instant>,
}

impl Watcher {
    pub fn new() -> Self {
        Self {
            names: HashMap::new(),
            known_before: cached_names().into_iter().collect(),
            activity: Activity::default(),
            last_dns: None,
        }
    }

    pub fn look(&mut self, pids: &HashSet<u32>) {
        if pids.iter().any(|p| !self.names.contains_key(p)) {
            for p in processes().into_iter().filter(|p| pids.contains(&p.pid) && !is_helper(&p.name)) {
                if !self.activity.processes.contains(&p.name) {
                    self.activity.processes.push(p.name.clone());
                }
                self.names.insert(p.pid, p.name);
            }
        }
        for row in tcp_rows(pids) {
            let process = self.names.get(&row.pid).cloned().unwrap_or_else(|| "unknown".into());
            if row.listening {
                let listener = Listener { process, port: row.local_port };
                if !row.local.is_loopback() && !self.activity.listeners.contains(&listener) {
                    self.activity.listeners.push(listener);
                }
            } else if is_other_machine(row.remote) {
                let known =
                    |c: &Connection| c.address == row.remote && c.port == row.remote_port && c.process == process;
                if !self.activity.connections.iter().any(known) {
                    self.activity.connections.push(Connection {
                        process,
                        address: row.remote,
                        port: row.remote_port,
                        host: None,
                    });
                }
            }
        }
        // Cache entries can expire within seconds, so names cannot wait until the end.
        if self.last_dns.is_none_or(|t| t.elapsed() >= DNS_INTERVAL) {
            self.name_hosts();
        }
    }

    pub fn finish(mut self) -> Activity {
        self.name_hosts();
        self.activity
    }

    fn name_hosts(&mut self) {
        if self.activity.connections.iter().all(|c| c.host.is_some()) {
            return;
        }
        self.last_dns = Some(Instant::now());
        // A name that entered the cache during the run is the likelier match.
        let (old, new): (Vec<_>, Vec<_>) = cached_names().into_iter().partition(|n| self.known_before.contains(n));
        for name in new.into_iter().chain(old) {
            let addresses = cached_addresses(&name);
            for c in self.activity.connections.iter_mut().filter(|c| c.host.is_none()) {
                if addresses.contains(&c.address) {
                    c.host = Some(name.clone());
                }
            }
        }
    }
}

fn is_other_machine(ip: IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified()
}
