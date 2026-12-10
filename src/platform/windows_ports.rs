//! Which process holds a port, for the "already in use" startup error.
//!
//! Read from the IP Helper tables (`GetExtendedTcpTable` /
//! `GetExtendedUdpTable`), which list each socket with its owning process;
//! the same data `netstat -ano` shows. Needs no administrator rights,
//! although the name of a process run by another user may be unreadable.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        af: u32,
        class: i32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        af: u32,
        class: i32,
        reserved: u32,
    ) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn QueryFullProcessImageNameW(
        process: isize,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
const UDP_TABLE_OWNER_PID: i32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const NO_ERROR: u32 = 0;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

/// One socket from the tables: its local address and owning process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    addr: SocketAddr,
    pid: u32,
}

/// The process listening on `addr` (TCP) or bound to it (UDP): its PID and,
/// when readable, its executable's file name.
///
/// A socket on the wildcard address of the same port counts, and so does a
/// specific address when `addr` is the wildcard: either one blocks the bind.
pub fn port_owner(addr: SocketAddr, udp: bool) -> Option<(u32, Option<String>)> {
    let mut rows = Vec::new();
    for af in [AF_INET, AF_INET6] {
        rows.extend(read_table(af, udp).unwrap_or_default());
    }
    let row = pick_owner(&rows, addr)?;
    Some((row.pid, process_name(row.pid)))
}

/// The row that conflicts with `addr`, preferring an exact address match.
fn pick_owner(rows: &[Row], addr: SocketAddr) -> Option<Row> {
    let same_port = |r: &&Row| r.addr.port() == addr.port() && r.addr.is_ipv4() == addr.is_ipv4();
    rows.iter()
        .filter(same_port)
        .find(|r| r.addr.ip() == addr.ip())
        .or_else(|| {
            rows.iter()
                .filter(same_port)
                .find(|r| r.addr.ip().is_unspecified() || addr.ip().is_unspecified())
        })
        .copied()
}

/// Read one table into rows. The row layouts are fixed by the API:
/// MIB_TCPROW_OWNER_PID (24 bytes), MIB_TCP6ROW_OWNER_PID (56),
/// MIB_UDPROW_OWNER_PID (12) and MIB_UDP6ROW_OWNER_PID (28), after a
/// 4-byte count.
fn read_table(af: u32, udp: bool) -> Option<Vec<Row>> {
    let mut size: u32 = 0;
    let call = |buf: *mut c_void, size: &mut u32| unsafe {
        if udp {
            GetExtendedUdpTable(buf, size, 0, af, UDP_TABLE_OWNER_PID, 0)
        } else {
            GetExtendedTcpTable(buf, size, 0, af, TCP_TABLE_OWNER_PID_LISTENER, 0)
        }
    };
    // The table can grow between the size query and the read.
    let mut buf: Vec<u32> = Vec::new();
    for _ in 0..4 {
        let result = call(buf.as_mut_ptr() as *mut c_void, &mut size);
        if result == NO_ERROR {
            let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
            return Some(parse_table(
                &bytes[..(size as usize).min(bytes.len())],
                af,
                udp,
            ));
        }
        if result != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        buf = vec![0u32; (size as usize).div_ceil(4) + 16];
        size = (buf.len() * 4) as u32;
    }
    None
}

fn parse_table(bytes: &[u8], af: u32, udp: bool) -> Vec<Row> {
    let u32_at = |off: usize| -> Option<u32> {
        bytes
            .get(off..off + 4)
            .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    };
    // Ports sit in the low 16 bits, in network byte order.
    let port_at = |off: usize| -> Option<u16> {
        bytes
            .get(off..off + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    let v6_at = |off: usize| -> Option<Ipv6Addr> {
        let b: [u8; 16] = bytes.get(off..off + 16)?.try_into().ok()?;
        Some(Ipv6Addr::from(b))
    };
    let Some(count) = u32_at(0) else {
        return Vec::new();
    };
    // (row size, address offset, port offset, pid offset)
    let (row, addr_off, port_off, pid_off) = match (af == AF_INET6, udp) {
        (false, false) => (24, 4, 8, 20),
        (true, false) => (56, 0, 20, 52),
        (false, true) => (12, 0, 4, 8),
        (true, true) => (28, 0, 20, 24),
    };
    let mut rows = Vec::new();
    for n in 0..count as usize {
        let base = 4 + n * row;
        let ip = if af == AF_INET6 {
            v6_at(base + addr_off).map(IpAddr::V6)
        } else {
            bytes
                .get(base + addr_off..base + addr_off + 4)
                .map(|b| IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
        };
        let (Some(ip), Some(port), Some(pid)) =
            (ip, port_at(base + port_off), u32_at(base + pid_off))
        else {
            break;
        };
        rows.push(Row {
            addr: SocketAddr::new(ip, port),
            pid,
        });
    }
    rows
}

/// The executable's file name for `pid`, e.g. `bunker.exe`.
fn process_name(pid: u32) -> Option<String> {
    if pid == 4 {
        return Some("System".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        path.rsplit(['\\', '/']).next().map(String::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_read_from_the_table_layout() {
        // Two IPv4 TCP rows: 127.0.0.1:8080 by PID 1234, 0.0.0.0:53 by PID 4.
        let mut bytes = 2u32.to_ne_bytes().to_vec();
        for (ip, port, pid) in [([127, 0, 0, 1], 8080u16, 1234u32), ([0, 0, 0, 0], 53, 4)] {
            bytes.extend(2u32.to_ne_bytes()); // state
            bytes.extend(ip);
            let mut p = [0u8; 4];
            p[..2].copy_from_slice(&port.to_be_bytes());
            bytes.extend(p);
            bytes.extend([0u8; 8]); // remote address and port
            bytes.extend(pid.to_ne_bytes());
        }
        let rows = parse_table(&bytes, AF_INET, false);
        assert_eq!(
            rows,
            [
                Row {
                    addr: "127.0.0.1:8080".parse().unwrap(),
                    pid: 1234
                },
                Row {
                    addr: "0.0.0.0:53".parse().unwrap(),
                    pid: 4
                }
            ]
        );
        // A table cut short stops at the last whole row.
        assert_eq!(parse_table(&bytes[..30], AF_INET, false).len(), 1);
    }

    #[test]
    fn the_owner_is_the_exact_or_the_wildcard_socket() {
        let row = |a: &str, pid| Row {
            addr: a.parse().unwrap(),
            pid,
        };
        let rows = [
            row("0.0.0.0:8080", 1),
            row("192.168.1.5:8080", 2),
            row("127.0.0.1:9000", 3),
        ];
        let owner = |a: &str| pick_owner(&rows, a.parse().unwrap()).map(|r| r.pid);
        assert_eq!(owner("192.168.1.5:8080"), Some(2));
        assert_eq!(owner("127.0.0.1:8080"), Some(1));
        assert_eq!(owner("0.0.0.0:9000"), Some(3));
        assert_eq!(owner("127.0.0.1:9001"), None);
        assert_eq!(owner("[::1]:8080"), None);
    }

    /// The real tables: a socket this test opens is found, with this
    /// process as its owner.
    #[test]
    fn a_listening_socket_is_found_with_its_process() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (pid, name) = port_owner(addr, false).expect("listed");
        assert_eq!(pid, std::process::id());
        assert!(name.unwrap().to_ascii_lowercase().ends_with(".exe"));

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        assert_eq!(
            port_owner(addr, true).map(|o| o.0),
            Some(std::process::id())
        );
    }
}
