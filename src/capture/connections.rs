//! TCP connections that are already open, from IP Helper's connection table. ETW only reports
//! what happens from the start of a session on, so an attached program's idle connections would
//! otherwise stay invisible until they next move data. Works without elevation.
//!
//! UDP has no counterpart: its table lists bound ports, not who they talk to.

use super::CaptureError;
use crate::model::OpenConnection;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_CLOSE_WAIT,
    MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

struct Row {
    pid: u32,
    state: i32,
    local: SocketAddr,
    remote: SocketAddr,
}

/// Every open TCP connection on the machine with its owner, IPv4 and IPv6.
pub fn list() -> Result<Vec<OpenConnection>, CaptureError> {
    let mut rows: Vec<Row> = Vec::new();
    rows.extend(table::<MIB_TCPROW_OWNER_PID>(AF_INET.0)?.iter().map(|r| Row {
        pid: r.dwOwningPid,
        state: r.dwState as i32,
        local: v4(r.dwLocalAddr, r.dwLocalPort),
        remote: v4(r.dwRemoteAddr, r.dwRemotePort),
    }));
    rows.extend(table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6.0)?.iter().map(|r| Row {
        pid: r.dwOwningPid,
        state: r.dwState as i32,
        local: v6(r.ucLocalAddr, r.dwLocalPort),
        remote: v6(r.ucRemoteAddr, r.dwRemotePort),
    }));
    let listening: HashSet<(u32, u16)> = rows
        .iter()
        .filter(|r| r.state == MIB_TCP_STATE_LISTEN.0)
        .map(|r| (r.pid, r.local.port()))
        .collect();
    Ok(rows
        .into_iter()
        .filter(|r| [MIB_TCP_STATE_ESTAB.0, MIB_TCP_STATE_CLOSE_WAIT.0].contains(&r.state))
        .map(|r| OpenConnection {
            pid: r.pid,
            local: r.local,
            remote: r.remote,
            inbound: listening.contains(&(r.pid, r.local.port())),
        })
        .collect())
}

/// Addresses and ports are stored in network byte order, ports in the low half of a DWORD.
fn v4(addr: u32, port: u32) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes())),
        u16::from_be(port as u16),
    )
}

fn v6(addr: [u8; 16], port: u32) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(addr)), u16::from_be(port as u16))
}

/// The table for one address family: a DWORD row count, then the rows. `T` must be the row type
/// that belongs to `family`; both are plain DWORDs and bytes, valid for any bit pattern.
fn table<T: Copy>(family: u16) -> Result<Vec<T>, CaptureError> {
    let mut size = 0u32;
    let mut buf: Vec<u32> = Vec::new();
    // The table can grow between the sizing call and the real one, so try a few times.
    for _ in 0..5 {
        let out = (!buf.is_empty()).then_some(buf.as_mut_ptr().cast());
        // Safety: `out` is null or a buffer of at least `size` bytes; the call updates `size`.
        let status = unsafe {
            GetExtendedTcpTable(out, &mut size, false, family.into(), TCP_TABLE_OWNER_PID_ALL, 0)
        };
        match WIN32_ERROR(status) {
            ERROR_SUCCESS if !buf.is_empty() => {
                let bytes = buf.len() * 4;
                let room = (bytes - 4) / std::mem::size_of::<T>();
                let n = (buf[0] as usize).min(room);
                // Safety: the rows start after the count, are DWORD aligned like `buf`, and `n`
                // of them fit in it.
                let rows = unsafe { std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<T>(), n) };
                return Ok(rows.to_vec());
            }
            ERROR_SUCCESS | ERROR_INSUFFICIENT_BUFFER => {
                size += 4096;
                buf = vec![0u32; size.div_ceil(4) as usize];
                size = buf.len() as u32 * 4;
            }
            e => {
                return Err(CaptureError::win32(
                    "GetExtendedTcpTable",
                    windows::core::Error::from(e),
                ))
            }
        }
    }
    Err(CaptureError::Other(
        "the TCP connection table kept growing while it was being read".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    /// A real connection on `addr` shows up as two rows of this process, one per end.
    fn both_ends(addr: &str) {
        let server = TcpListener::bind(addr).unwrap();
        let at = server.local_addr().unwrap();
        let client = TcpStream::connect(at).unwrap();
        let (accepted, _) = server.accept().unwrap();
        let from = client.local_addr().unwrap();
        let mine: Vec<OpenConnection> = list()
            .unwrap()
            .into_iter()
            .filter(|c| c.pid == std::process::id())
            .collect();
        let end = |local, remote| mine.iter().find(|c| c.local == local && c.remote == remote);
        assert!(!end(from, at).expect("client end").inbound);
        assert!(end(at, from).expect("server end").inbound);
        drop((client, accepted));
    }

    #[test]
    fn finds_an_ipv4_connection_and_who_opened_it() {
        both_ends("127.0.0.1:0");
    }

    #[test]
    fn finds_an_ipv6_connection_and_who_opened_it() {
        both_ends("[::1]:0");
    }
}
