use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    #[serde(rename = "TCP")]
    Tcp,
    #[serde(rename = "UDP")]
    Udp,
}

/// Coarse classification so the UI can clearly separate established
/// connections from listening sockets.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionKind {
    /// TCP connection in ESTABLISHED state.
    Established,
    /// TCP socket in LISTEN state (waiting for inbound connections).
    Listening,
    /// TCP connection in a transitional state (SYN_SENT, FIN_WAIT, TIME_WAIT ...).
    Transitional,
    /// UDP socket bound to a local port. UDP is connectionless: there is no
    /// remote endpoint or state in the OS table.
    UdpEndpoint,
}

/// One row of the OS TCP/UDP owner-PID tables.
///
/// NOTE: these tables contain no byte counters. NetControl Milestone 1
/// deliberately does not show data usage.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Connection {
    pub pid: u32,
    /// Process creation time (FILETIME ticks) of the owning process, when the
    /// owner could be resolved in the same refresh. Guards against PID reuse.
    pub process_start: Option<u64>,
    pub process_name: String,
    /// Group id of the owning application (see `grouping`), if resolved.
    pub app_id: Option<String>,
    pub app_name: String,
    pub protocol: Protocol,
    pub ipv6: bool,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    /// Raw state name, e.g. "ESTABLISHED", "LISTEN", "TIME_WAIT", or "-" for UDP.
    pub state: String,
    pub kind: ConnectionKind,
}

impl Connection {
    pub fn key(&self) -> String {
        format!(
            "{:?}|{}|{}:{}|{}:{}",
            self.protocol, self.pid, self.local_addr, self.local_port, self.remote_addr, self.remote_port
        )
    }
}

pub fn tcp_state_name(state: u32) -> (&'static str, ConnectionKind) {
    match state {
        1 => ("CLOSED", ConnectionKind::Transitional),
        2 => ("LISTEN", ConnectionKind::Listening),
        3 => ("SYN_SENT", ConnectionKind::Transitional),
        4 => ("SYN_RECEIVED", ConnectionKind::Transitional),
        5 => ("ESTABLISHED", ConnectionKind::Established),
        6 => ("FIN_WAIT_1", ConnectionKind::Transitional),
        7 => ("FIN_WAIT_2", ConnectionKind::Transitional),
        8 => ("CLOSE_WAIT", ConnectionKind::Transitional),
        9 => ("CLOSING", ConnectionKind::Transitional),
        10 => ("LAST_ACK", ConnectionKind::Transitional),
        11 => ("TIME_WAIT", ConnectionKind::Transitional),
        12 => ("DELETE_TCB", ConnectionKind::Transitional),
        _ => ("UNKNOWN", ConnectionKind::Transitional),
    }
}
