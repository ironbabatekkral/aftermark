//! Processes, TCP connections and the DNS cache.

use std::collections::HashSet;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::LazyLock;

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

use crate::activity::{Process, TcpRow};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const STATE_LISTEN: u32 = 2;

pub(crate) fn reverse_name(address: IpAddr) -> Option<String> {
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

/// Aftermark starts no processes of its own here.
pub(crate) fn is_helper(_: &str) -> bool {
    false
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

pub(crate) fn tcp_rows(pids: &HashSet<u32>) -> Vec<TcpRow> {
    // Ports and IPv4 addresses are stored in network byte order.
    let port = |raw: u32| u16::from_be(raw as u16);
    let v4 = |raw: u32| IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()));
    let v6 = |raw: [u8; 16]| Ipv6Addr::from(raw).to_canonical();
    let mut rows: Vec<TcpRow> = tcp_table::<MIB_TCPROW_OWNER_PID>(AF_INET)
        .into_iter()
        .map(|r| TcpRow {
            pid: r.dwOwningPid,
            listening: r.dwState == STATE_LISTEN,
            local: v4(r.dwLocalAddr),
            local_port: port(r.dwLocalPort),
            remote: v4(r.dwRemoteAddr),
            remote_port: port(r.dwRemotePort),
        })
        .collect();
    rows.extend(tcp_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6).into_iter().map(|r| TcpRow {
        pid: r.dwOwningPid,
        listening: r.dwState == STATE_LISTEN,
        local: v6(r.ucLocalAddr),
        local_port: port(r.dwLocalPort),
        remote: v6(r.ucRemoteAddr),
        remote_port: port(r.dwRemotePort),
    }));
    rows.retain(|r| pids.contains(&r.pid));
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
pub(crate) fn cached_names() -> Vec<String> {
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
pub(crate) fn cached_addresses(name: &str) -> Vec<IpAddr> {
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
