//! Return a TCP socket to CLOSE: the connection leaves the demux table, the
//! peer names clear, and the local name keeps only what `bind` fixed.

use core::sync::atomic::Ordering;

use super::connect_state::{BIND_ADDR_LOCK, BIND_PORT_LOCK, SS_UNCONNECTED};
use super::{stack, InetSocket, SockKind};
use crate::stack::TcpEntry;

/// Disconnect `entry` from `sock` under the lifecycle lock `local_port`.
/// An implicit port is released when the transport closes; an implicit
/// source address is forgotten, so the next `connect` chooses both again.
/// # C: O(log N + N_port) # Lk: sock.local_port held
pub(crate) fn tcp_disconnect_locked(sock: &InetSocket, local_port: &mut Option<u16>,
                                    entry: &alloc::sync::Arc<TcpEntry>) {
    entry.close_and_wake();
    stack().tcp_disconnect_entry(entry);
    if !sock.bind_locked(BIND_PORT_LOCK) {
        if let Some(bind) = sock.tcp_bind.lock().take() { stack().tcp_release_bind(&bind); }
        *local_port = None;
    }
    if !sock.bind_locked(BIND_ADDR_LOCK) {
        *sock.local_ip.lock() = crate::Ipv4Addr::ANY;
        *sock.local_ip6.lock() = crate::Ipv6Addr::ANY;
    }
    *sock.peer.lock() = None;
    *sock.peer6.lock() = None;
    sock.peer6_scope.store(0, Ordering::Release);
    *sock.kind.lock() = SockKind::TcpInit;
    sock.set_conn_state(SS_UNCONNECTED);
}

/// Report a finished attempt's error and return the socket to unconnected,
/// when `entry` is still its connection: Linux `sock_error` then
/// `disconnect`. # C: O(log N) # Lk: takes sock.local_port
pub(crate) fn reap_failed_connect(sock: &InetSocket, entry: &alloc::sync::Arc<TcpEntry>)
    -> crate::NetError
{
    let mut local_port = sock.local_port.lock();
    let error = crate::sock_error::terminal_connect_error(sock.error.take());
    let current = matches!(&*sock.kind.lock(),
        SockKind::TcpConn(held) if alloc::sync::Arc::ptr_eq(held, entry));
    if current && !sock.released.load(Ordering::Acquire) {
        tcp_disconnect_locked(sock, &mut local_port, entry);
    }
    error
}
