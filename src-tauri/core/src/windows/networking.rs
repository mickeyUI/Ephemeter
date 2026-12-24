//! Active connection discovery via IP Helper.
//!
//! `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` and
//! `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` for IPv4 and IPv6 return one row
//! per socket with the owning PID. Limitations (documented, not hidden):
//!   * These are snapshots; short-lived connections can start and end between
//!     two refreshes and will never be seen.
//!   * UDP is connectionless: only bound local endpoints exist - no remote
//!     address and no state.
//!   * The tables carry NO byte counters. Data-usage accounting would need ETW
//!     or WFP callouts and is out of scope for Milestone 1.
//!   * The owning PID is read atomically with the row, but the process behind
//!     it is resolved afterwards; `grouping` cross-checks start times.

use crate::models::connection::tcp_state_name;
use crate::models::{Connection, ConnectionKind, Protocol};
use crate::policy::normalize;
use crate::windows::processes;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

fn port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn fetch_table<F>(mut f: F) -> Result<Vec<u8>, String>
where
    F: FnMut(*mut core::ffi::c_void, &mut u32) -> u32,
{
    let mut size = 0u32;
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..8 {
        let rc = f(if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr() as *mut _ }, &mut size);
        if rc == NO_ERROR.0 {
            return Ok(buf);
        }
        if rc == ERROR_INSUFFICIENT_BUFFER.0 {
            buf = vec![0u8; size as usize + 4096]; // table can grow between calls
            size = buf.len() as u32;
            continue;
        }
        return Err(format!("IP Helper error {rc}"));
    }
    Err("connection table kept growing".into())
}

/// A raw TCP row kept for `terminate_tcp_for_paths`.
#[derive(Clone, Copy)]
struct Tcp4Row {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    pid: u32,
}

fn tcp4_rows() -> Result<Vec<Tcp4Row>, String> {
    let buf = fetch_table(|p, sz| unsafe {
        GetExtendedTcpTable(if p.is_null() { None } else { Some(p) }, sz, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    if buf.is_empty() {
        return Ok(vec![]);
    }
    unsafe {
        let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let n = (*table).dwNumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), n);
        Ok(rows
            .iter()
            .map(|r| Tcp4Row {
                state: r.dwState,
                local_addr: r.dwLocalAddr,
                local_port: r.dwLocalPort,
                remote_addr: r.dwRemoteAddr,
                remote_port: r.dwRemotePort,
                pid: r.dwOwningPid,
            })
            .collect())
    }
}

fn blank(pid: u32, proto: Protocol, ipv6: bool) -> Connection {
    Connection {
        pid,
        process_start: None,
        process_name: String::new(),
        app_id: None,
        app_name: String::new(),
        protocol: proto,
        ipv6,
        local_addr: String::new(),
        local_port: 0,
        remote_addr: String::new(),
        remote_port: 0,
        state: "-".into(),
        kind: ConnectionKind::UdpEndpoint,
    }
}

pub fn list_connections() -> Result<Vec<Connection>, String> {
    let mut out: Vec<Connection> = Vec::new();

    for r in tcp4_rows()? {
        let (name, kind) = tcp_state_name(r.state);
        let mut c = blank(r.pid, Protocol::Tcp, false);
        c.local_addr = Ipv4Addr::from(r.local_addr.to_ne_bytes()).to_string();
        c.local_port = port(r.local_port);
        if kind != ConnectionKind::Listening {
            c.remote_addr = Ipv4Addr::from(r.remote_addr.to_ne_bytes()).to_string();
            c.remote_port = port(r.remote_port);
        }
        c.state = name.into();
        c.kind = kind;
        out.push(c);
    }

    // TCP over IPv6
    let buf = fetch_table(|p, sz| unsafe {
        GetExtendedTcpTable(if p.is_null() { None } else { Some(p) }, sz, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    if !buf.is_empty() {
        unsafe {
            let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
            let rows = std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize);
            for r in rows {
                let (name, kind) = tcp_state_name(r.dwState);
                let mut c = blank(r.dwOwningPid, Protocol::Tcp, true);
                c.local_addr = Ipv6Addr::from(r.ucLocalAddr).to_string();
                c.local_port = port(r.dwLocalPort);
                if kind != ConnectionKind::Listening {
                    c.remote_addr = Ipv6Addr::from(r.ucRemoteAddr).to_string();
                    c.remote_port = port(r.dwRemotePort);
                }
                c.state = name.into();
                c.kind = kind;
                out.push(c);
            }
        }
    }

    // UDP over IPv4
    let buf = fetch_table(|p, sz| unsafe {
        GetExtendedUdpTable(if p.is_null() { None } else { Some(p) }, sz, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
    })?;
    if !buf.is_empty() {
        unsafe {
            let table = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
            let rows = std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize);
            for r in rows {
                let mut c = blank(r.dwOwningPid, Protocol::Udp, false);
                c.local_addr = Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string();
                c.local_port = port(r.dwLocalPort);
                out.push(c);
            }
        }
    }

    // UDP over IPv6
    let buf = fetch_table(|p, sz| unsafe {
        GetExtendedUdpTable(if p.is_null() { None } else { Some(p) }, sz, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
    })?;
    if !buf.is_empty() {
        unsafe {
            let table = buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
            let rows = std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize);
            for r in rows {
                let mut c = blank(r.dwOwningPid, Protocol::Udp, true);
                c.local_addr = Ipv6Addr::from(r.ucLocalAddr).to_string();
                c.local_port = port(r.dwLocalPort);
                out.push(c);
            }
        }
    }
    Ok(out)
}

#[derive(Default, Debug, Clone, Copy)]
pub struct KillReport {
    pub terminated: u32,
    pub failed: u32,
}

/// Is this TCP state one where an existing connection can be reset
/// (anything except LISTEN / CLOSED / TIME_WAIT / DELETE_TCB)?
fn killable(state: u32) -> bool {
    matches!(state, 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10)
}

/// Reset every live IPv4 TCP connection owned by a process whose image path is
/// in `paths`. Needs administrator rights (SetTcpEntry), which the service has.
///
/// Why this exists: WFP ALE filters decide on *new* flows (and re-authorize
/// existing ones in many cases) but are not guaranteed to tear down an
/// already-established TCP connection. Deleting the TCB makes "block" take
/// effect immediately and deterministically for IPv4 TCP.
/// There is no equivalent API for IPv6 TCP - see `count_established`.
pub fn terminate_tcp_for_paths(paths: &[String]) -> Result<KillReport, String> {
    let wanted: HashSet<String> = paths.iter().map(|p| normalize(p)).collect();
    let mut report = KillReport::default();
    let mut pid_ok: std::collections::HashMap<u32, bool> = std::collections::HashMap::new();
    for r in tcp4_rows()? {
        if !killable(r.state) {
            continue;
        }
        let owned = *pid_ok.entry(r.pid).or_insert_with(|| {
            processes::image_path_for_pid(r.pid).map(|p| wanted.contains(&normalize(&p))).unwrap_or(false)
        });
        if !owned {
            continue;
        }
        let mut row = MIB_TCPROW_LH::default();
        row.Anonymous.dwState = 12; // MIB_TCP_STATE_DELETE_TCB
        row.dwLocalAddr = r.local_addr;
        row.dwLocalPort = r.local_port;
        row.dwRemoteAddr = r.remote_addr;
        row.dwRemotePort = r.remote_port;
        let rc = unsafe { SetTcpEntry(&row) };
        if rc == NO_ERROR.0 {
            report.terminated += 1;
        } else {
            report.failed += 1;
        }
    }
    Ok(report)
}

/// (established IPv4, established IPv6) connections still owned by `paths`.
pub fn count_established(paths: &[String]) -> Result<(u32, u32), String> {
    let wanted: HashSet<String> = paths.iter().map(|p| normalize(p)).collect();
    let mut cache: std::collections::HashMap<u32, bool> = std::collections::HashMap::new();
    let (mut v4, mut v6) = (0, 0);
    for c in list_connections()? {
        if c.protocol != Protocol::Tcp || c.kind != ConnectionKind::Established {
            continue;
        }
        let owned = *cache.entry(c.pid).or_insert_with(|| {
            processes::image_path_for_pid(c.pid).map(|p| wanted.contains(&normalize(&p))).unwrap_or(false)
        });
        if owned {
            if c.ipv6 {
                v6 += 1
            } else {
                v4 += 1
            }
        }
    }
    Ok((v4, v6))
}
