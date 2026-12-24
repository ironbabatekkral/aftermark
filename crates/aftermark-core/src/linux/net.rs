//! Processes and TCP connections from /proc.

use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::activity::{Process, TcpRow};

const STATE_LISTEN: &str = "0A";
/// Aftermark's own processes inside a sandbox, which are not the program's doing.
pub(crate) const HELPER_NAME: &CStr = c"aftermark-box";

/// Leaves out zombies, which are done but not yet collected by their parent.
pub(crate) fn processes() -> Vec<Process> {
    let Ok(entries) = fs::read_dir("/proc") else { return Vec::new() };
    entries
        .flatten()
        .filter_map(|e| {
            let pid = e.file_name().to_str()?.parse().ok()?;
            let stat = fs::read_to_string(e.path().join("stat")).ok()?;
            // "pid (name) state parent ...", where the name can hold spaces and brackets.
            let (start, end) = (stat.find('(')?, stat.rfind(')')?);
            let mut fields = stat[end + 1..].split_whitespace();
            let state = fields.next()?;
            let parent = fields.next()?.parse().ok()?;
            (!matches!(state, "Z" | "X")).then(|| Process { pid, parent, name: stat[start + 1..end].into() })
        })
        .collect()
}

pub(crate) fn is_running(pid: u32) -> bool {
    fs::exists(format!("/proc/{pid}")).unwrap_or(false)
}

pub(crate) fn is_helper(name: &str) -> bool {
    HELPER_NAME.to_str() == Ok(name)
}

/// Whether the open files of a process can be seen. Not so for one that became root.
pub(crate) fn is_visible(pid: u32) -> bool {
    !fs::read_dir(format!("/proc/{pid}/fd")).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
}

pub(crate) fn tcp_rows(pids: &HashSet<u32>) -> Vec<TcpRow> {
    let mut owners: HashMap<u64, u32> = HashMap::new();
    for pid in pids {
        for file in fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
            if let Ok(target) = fs::read_link(file.path())
                && let Some(inode) = target.to_str().and_then(|t| t.strip_prefix("socket:[")?.strip_suffix(']'))
                && let Ok(inode) = inode.parse()
            {
                owners.insert(inode, *pid);
            }
        }
    }
    if owners.is_empty() {
        return Vec::new();
    }
    let mut rows = Vec::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let text = fs::read_to_string(table).unwrap_or_default();
        rows.extend(text.lines().skip(1).filter_map(|line| parse_row(line, &owners)));
    }
    rows
}

fn parse_row(line: &str, owners: &HashMap<u64, u32>) -> Option<TcpRow> {
    let fields: Vec<_> = line.split_whitespace().collect();
    let pid = *owners.get(&fields.get(9)?.parse().ok()?)?;
    let (local, local_port) = parse_address(fields[1])?;
    let (remote, remote_port) = parse_address(fields[2])?;
    Some(TcpRow { pid, listening: fields[3] == STATE_LISTEN, local, local_port, remote, remote_port })
}

/// The kernel prints addresses as hexadecimal words in its own byte order.
fn parse_address(text: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |n: usize| u32::from_str_radix(address.get(n * 8..n * 8 + 8)?, 16).ok().map(u32::to_ne_bytes);
    let ip = match address.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut bytes = [0; 16];
            for n in 0..4 {
                bytes[n * 4..n * 4 + 4].copy_from_slice(&word(n)?);
            }
            Ipv6Addr::from(bytes).to_canonical()
        }
        _ => return None,
    };
    Some((ip, port))
}

/// There is no DNS cache that every Linux system shares.
pub(crate) fn cached_names() -> Vec<String> {
    Vec::new()
}

pub(crate) fn cached_addresses(_: &str) -> Vec<IpAddr> {
    Vec::new()
}

pub(crate) fn reverse_name(address: IpAddr) -> Option<String> {
    let mut name = [0; libc::NI_MAXHOST as usize];
    // SAFETY: each branch passes a fully initialized address with its exact size, and the
    // buffer length goes along with the buffer.
    let status = unsafe {
        let look_up = |socket: *const libc::sockaddr, size: usize, name: &mut [libc::c_char]| {
            libc::getnameinfo(
                socket,
                size as libc::socklen_t,
                name.as_mut_ptr(),
                name.len() as _,
                std::ptr::null_mut(),
                0,
                libc::NI_NAMEREQD,
            )
        };
        match address {
            IpAddr::V4(ip) => {
                let mut socket: libc::sockaddr_in = std::mem::zeroed();
                socket.sin_family = libc::AF_INET as _;
                socket.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
                look_up((&raw const socket).cast(), size_of_val(&socket), &mut name)
            }
            IpAddr::V6(ip) => {
                let mut socket: libc::sockaddr_in6 = std::mem::zeroed();
                socket.sin6_family = libc::AF_INET6 as _;
                socket.sin6_addr.s6_addr = ip.octets();
                look_up((&raw const socket).cast(), size_of_val(&socket), &mut name)
            }
        }
    };
    let bytes: Vec<u8> = name.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    (status == 0 && !bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn kernel_addresses_are_decoded() {
        assert_eq!(parse_address("0100007F:01BB"), Some((Ipv4Addr::LOCALHOST.into(), 443)));
        assert_eq!(parse_address("00000000000000000000000001000000:0050"), Some((Ipv6Addr::LOCALHOST.into(), 80)));
        assert_eq!(parse_address("0000000000000000FFFF00000100007F:0050"), Some((Ipv4Addr::LOCALHOST.into(), 80)));
    }
}
