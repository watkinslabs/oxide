//! Socket-level connect state (`socket.state`, distinct from the TCP state)
//! and the stream `connect` ladder that reads both, plus the bind locks that
//! decide which names a disconnect keeps.

use core::sync::atomic::Ordering;

use super::{InetSocket, NetError, SockKind};
use crate::tcp_state::{owner_state, TcpState};

/// `SS_UNCONNECTED`: no connect issued, or the last one failed and was reaped.
pub const SS_UNCONNECTED: u8 = 1;
/// `SS_CONNECTING`: a connect started and its outcome is not yet reported.
pub const SS_CONNECTING: u8 = 2;
/// `SS_CONNECTED`: a connect reported success, or the socket was accepted.
pub const SS_CONNECTED: u8 = 3;

/// `SOCK_BINDADDR_LOCK`: `bind` named a local address.
pub const BIND_ADDR_LOCK: u8 = 1 << 0;
/// `SOCK_BINDPORT_LOCK`: `bind` named a local port.
pub const BIND_PORT_LOCK: u8 = 1 << 1;

/// Transport state a stream `connect` distinguishes.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Transport {
    /// TCP CLOSE: never opened, or ended by reset, timeout or error.
    Closed,
    /// SYN-SENT or SYN-RECV: the handshake is in flight.
    Handshake,
    /// Any other state: listening, synchronized or closing.
    Open,
}

/// What one `connect` on a stream socket does.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ConnectStep {
    /// Start a new active open.
    Start,
    /// Return this error without touching the socket.
    Fail(NetError),
    /// The handshake is in flight: `EALREADY` without waiting, else wait.
    Await,
    /// The attempt ended: report its pending error and return to unconnected.
    Reap,
    /// The attempt completed since the last call: report success once.
    Complete,
}

/// The stream `connect` ladder over socket state `ss`, transport state and a
/// fast-open handshake deferred to the first write. # C: O(1)
pub fn connect_step(ss: u8, transport: Transport, deferred: bool) -> ConnectStep {
    match ss {
        SS_CONNECTED => ConnectStep::Fail(NetError::Eisconn),
        SS_CONNECTING if deferred => ConnectStep::Fail(NetError::Eisconn),
        SS_CONNECTING => match transport {
            Transport::Handshake => ConnectStep::Await,
            Transport::Closed => ConnectStep::Reap,
            Transport::Open => ConnectStep::Complete,
        },
        SS_UNCONNECTED if transport == Transport::Closed => ConnectStep::Start,
        SS_UNCONNECTED => ConnectStep::Fail(NetError::Eisconn),
        _ => ConnectStep::Fail(NetError::Einval),
    }
}

/// Transport state of a TCP socket's current kind. # C: O(1)
pub fn transport(kind: &SockKind) -> Transport {
    match kind {
        SockKind::TcpConn(entry) => match owner_state(entry.conn.lock().state) {
            TcpState::Closed => Transport::Closed,
            TcpState::SynSent | TcpState::SynRecv => Transport::Handshake,
            _ => Transport::Open,
        },
        SockKind::TcpListener(_) => Transport::Open,
        _ => Transport::Closed,
    }
}

/// Bind locks a successful `bind` of `addr_any`/`port` records. # C: O(1)
pub fn bind_locks(addr_any: bool, port: u16) -> u8 {
    (if addr_any { 0 } else { BIND_ADDR_LOCK }) | (if port != 0 { BIND_PORT_LOCK } else { 0 })
}

impl InetSocket {
    /// Socket-level connect state. # C: O(1)
    pub fn conn_state(&self) -> u8 { self.conn_state.load(Ordering::Acquire) }

    /// Publish socket-level connect state. # C: O(1)
    pub(crate) fn set_conn_state(&self, ss: u8) { self.conn_state.store(ss, Ordering::Release); }

    /// Whether `bind` fixed `lock`. # C: O(1)
    pub(crate) fn bind_locked(&self, lock: u8) -> bool {
        self.user_locks.load(Ordering::Acquire) & lock != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconnected_closed_socket_starts_and_anything_else_is_connected() {
        assert_eq!(connect_step(SS_UNCONNECTED, Transport::Closed, false), ConnectStep::Start);
        // A listening socket stays SS_UNCONNECTED with a non-CLOSE transport.
        assert_eq!(connect_step(SS_UNCONNECTED, Transport::Open, false),
            ConnectStep::Fail(NetError::Eisconn));
    }

    #[test]
    fn connecting_socket_follows_its_transport() {
        assert_eq!(connect_step(SS_CONNECTING, Transport::Handshake, false), ConnectStep::Await);
        assert_eq!(connect_step(SS_CONNECTING, Transport::Closed, false), ConnectStep::Reap);
        assert_eq!(connect_step(SS_CONNECTING, Transport::Open, false), ConnectStep::Complete);
        assert_eq!(connect_step(SS_CONNECTING, Transport::Closed, true),
            ConnectStep::Fail(NetError::Eisconn));
    }

    #[test]
    fn connected_socket_is_eisconn_even_after_reset() {
        assert_eq!(connect_step(SS_CONNECTED, Transport::Closed, false),
            ConnectStep::Fail(NetError::Eisconn));
        assert_eq!(connect_step(SS_CONNECTED, Transport::Open, false),
            ConnectStep::Fail(NetError::Eisconn));
    }

    #[test]
    fn bind_locks_follow_the_named_parts() {
        assert_eq!(bind_locks(true, 0), 0);
        assert_eq!(bind_locks(false, 0), BIND_ADDR_LOCK);
        assert_eq!(bind_locks(true, 80), BIND_PORT_LOCK);
        assert_eq!(bind_locks(false, 80), BIND_ADDR_LOCK | BIND_PORT_LOCK);
    }
}
