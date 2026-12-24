//! What the program's processes did while running: which ones there were and who they talked to.
//!
//! This samples Windows' own connection table, so it needs no driver or administrator rights,
//! but a connection that opens and closes between two samples is missed.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::NetworkManagement::Dns::{
    DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDA, DNS_RECORDW, DNS_TYPE_A, DNS_TYPE_AAAA, DnsFree, DnsFreeFlat,
    DnsFreeRecordList, DnsQuery_W,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::{GetNameInfoW, SOCKADDR_INET, WSADATA, WSAStartup, socklen_t};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{PCWSTR, PWSTR, s, w};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const STATE_LISTEN: u32 = 2;
const DNS_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub process: String,
    pub address: IpAddr,
    pub port: u16,
    /// Best guess, from the Windows DNS cache or a reverse lookup. Several names can share one address.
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

fn reverse_name(address: IpAddr) -> Option<String> {
    const NI_NAMEREQD: i32 = 4;
    // SAFETY: returns 0 or an error code; started once and never cleaned up, which Windows allows.
    static WINSOCK: LazyLock<bool> = LazyLock::new(|| unsafe { WSAStartup(0x0202, &mut WSADATA::default()) == 0 });
    if !*WINSOCK {
        return None;
    }
    let socket = SOCKADDR_INET::from(SocketAddr::new(address, 0));
    let mut name = [0u16; 1025];
    // SAFETY: `socket` is a complete SOCKADDR_INET and the buffer length is passed along.
    let status = unsafe {
        GetNameInfoW(
            (&raw const socket).cast(),
            socklen_t(size_of_val(&socket) as i32),
            Some(&mut name),
            None,
            NI_NAMEREQD,
        )
    };
    let end = name.iter().position(|c| *c == 0)?;
    (status == 0 && end > 0).then(|| String::from_utf16_lossy(&name[..end]))
}

pub(crate) struct Process {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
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
            for p in processes().into_iter().filter(|p| pids.contains(&p.pid)) {
                if !self.activity.processes.contains(&p.name) {
                    self.activity.processes.push(p.name.clone());
                }
                self.names.insert(p.pid, p.name);
            }
        }
        for row in tcp_rows().into_iter().filter(|r| pids.contains(&r.pid)) {
            let process = self.names.get(&row.pid).cloned().unwrap_or_else(|| "unknown".into());
            if row.state == STATE_LISTEN {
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

pub(crate) fn processes() -> Vec<Process> {
    let mut out = Vec::new();
    // SAFETY: the snapshot handle is closed below and `entry` carries its own size.
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return out };
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(snapshot, &mut entry).is_ok();
        while more {
            let end = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len());
            out.push(Process {
                pid: entry.th32ProcessID,
                parent: entry.th32ParentProcessID,
                name: String::from_utf16_lossy(&entry.szExeFile[..end]),
            });
            more = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);
    }
    out
}

struct TcpRow {
    pid: u32,
    state: u32,
    local: IpAddr,
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
}

fn tcp_rows() -> Vec<TcpRow> {
    // Ports and IPv4 addresses are stored in network byte order.
    let port = |raw: u32| u16::from_be(raw as u16);
    let v4 = |raw: u32| IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()));
    let v6 = |raw: [u8; 16]| Ipv6Addr::from(raw).to_canonical();
    let mut rows: Vec<TcpRow> = tcp_table::<MIB_TCPROW_OWNER_PID>(AF_INET)
        .into_iter()
        .map(|r| TcpRow {
            pid: r.dwOwningPid,
            state: r.dwState,
            local: v4(r.dwLocalAddr),
            local_port: port(r.dwLocalPort),
            remote: v4(r.dwRemoteAddr),
            remote_port: port(r.dwRemotePort),
        })
        .collect();
    rows.extend(tcp_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6).into_iter().map(|r| TcpRow {
        pid: r.dwOwningPid,
        state: r.dwState,
        local: v6(r.ucLocalAddr),
        local_port: port(r.dwLocalPort),
        remote: v6(r.ucRemoteAddr),
        remote_port: port(r.dwRemotePort),
    }));
    rows
}

/// `Row` must be the row type Windows uses for `family`.
fn tcp_table<Row: Copy>(family: u32) -> Vec<Row> {
    let mut bytes = 32 * 1024u32;
    // The table can grow between asking for its size and reading it.
    for _ in 0..4 {
        let mut buffer = vec![0u32; bytes.div_ceil(4) as usize];
        bytes = (buffer.len() * 4) as u32;
        // SAFETY: `buffer` is at least `bytes` long. On success it holds a u32 count followed by that many rows.
        unsafe {
            let table = buffer.as_mut_ptr();
            if GetExtendedTcpTable(Some(table.cast()), &mut bytes, false, family, TCP_TABLE_OWNER_PID_ALL, 0) == 0 {
                let rows = table.add(1).cast::<Row>();
                return (0..*table as usize).map(|n| rows.add(n).read_unaligned()).collect();
            }
        }
    }
    Vec::new()
}

/// Undocumented but stable since Windows XP; `ipconfig /displaydns` uses it.
#[repr(C)]
struct CacheEntry {
    next: *mut CacheEntry,
    name: PWSTR,
    record_type: u16,
    data_length: u16,
    flags: u32,
}

/// Recent Windows versions only list the cache for administrators; the result is empty otherwise.
fn cached_names() -> Vec<String> {
    type GetTable = unsafe extern "system" fn(*mut *mut CacheEntry) -> i32;
    let mut names = Vec::new();
    // SAFETY: the function is looked up by name and has had this signature in every release.
    // Each entry and its name are separate heap blocks, freed once after being read.
    unsafe {
        let Ok(library) = LoadLibraryW(w!("dnsapi.dll")) else { return names };
        let Some(function) = GetProcAddress(library, s!("DnsGetCacheDataTable")) else { return names };
        let get_table: GetTable = std::mem::transmute(function);
        let mut entry = std::ptr::null_mut();
        if get_table(&mut entry) == 0 {
            return names;
        }
        while !entry.is_null() {
            let CacheEntry { next, name, .. } = entry.read();
            if !name.is_null() {
                names.extend(name.to_string());
                DnsFree(Some(name.as_ptr().cast()), DnsFreeFlat);
            }
            DnsFree(Some(entry.cast()), DnsFreeFlat);
            entry = next;
        }
    }
    names.sort_unstable();
    names.dedup();
    names
}

/// Answers from the cache only; nothing is sent to a DNS server.
fn cached_addresses(name: &str) -> Vec<IpAddr> {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut out = Vec::new();
    for kind in [DNS_TYPE_A, DNS_TYPE_AAAA] {
        let mut list: *mut DNS_RECORDA = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated. The W function returns wide records despite the
        // declared type, and the union field read matches each record's type.
        unsafe {
            let status = DnsQuery_W(PCWSTR(wide.as_ptr()), kind, DNS_QUERY_NO_WIRE_QUERY, None, &mut list, None);
            if status.0 == 0 {
                let mut record = list.cast::<DNS_RECORDW>();
                while let Some(r) = record.as_ref() {
                    if r.wType == DNS_TYPE_A.0 {
                        out.push(IpAddr::V4(Ipv4Addr::from(r.Data.A.IpAddress.to_ne_bytes())));
                    } else if r.wType == DNS_TYPE_AAAA.0 {
                        out.push(IpAddr::V6(Ipv6Addr::from(r.Data.AAAA.Ip6Address.IP6Byte)));
                    }
                    record = r.pNext;
                }
            }
            if !list.is_null() {
                DnsFree(Some(list.cast::<c_void>()), DnsFreeRecordList);
            }
        }
    }
    out
}
