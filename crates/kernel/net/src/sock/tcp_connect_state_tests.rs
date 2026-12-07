use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::connect_state::{SS_CONNECTED, SS_CONNECTING, SS_UNCONNECTED};
use super::{connect, BoundAddr, InetSocket, RemoteAddr, SockKind};
use crate::{Ipv4Addr, Ipv6Addr, NetError};

const WAIT_NS: i64 = 5_000_000_000;

fn lo(port: u16) -> RemoteAddr { RemoteAddr::Inet { ip: Ipv4Addr::LOOPBACK, port } }

fn tcp() -> Arc<InetSocket> {
    let sock = Arc::new(InetSocket::new_tcp());
    sock.opts.base.sndtimeo_ns.store(WAIT_NS, Ordering::Release);
    sock
}

fn listener(v6: bool, port: u16) -> Result<Arc<InetSocket>, NetError> {
    let sock = Arc::new(if v6 { InetSocket::new_tcp6() } else { InetSocket::new_tcp() });
    sock.opts.base.reuseaddr.store(1, Ordering::Release);
    if v6 { sock.opts.ipv6_v6only.store(1, Ordering::Release); }
    let addr = if v6 { BoundAddr::Inet6 { ip: Ipv6Addr::ANY, port, scope_id: 0 } }
               else { BoundAddr::Inet { ip: Ipv4Addr::ANY, port } };
    super::bind(&sock, addr)?;
    super::listen(&sock, 5)?;
    Ok(sock)
}

/// Abort and release every socket a test made, so no connection of the shared
/// stack keeps a timer armed for a later test's `run_due`.
fn close(socks: &[&Arc<InetSocket>]) {
    use crate::sock_opts::sol_socket::{flag, Scalar};
    for sock in socks {
        sock.opts.base.generic.set_flag(flag::LINGER, true);
        sock.opts.base.generic.set_scalar(Scalar::LingerSeconds, 0);
        sock.release_file();
    }
    settle();
}

fn settle() { for _ in 0..4 { super::drain_loopback(); } }

fn is_init(sock: &InetSocket) -> bool { matches!(*sock.kind.lock(), SockKind::TcpInit) }

/// A blocking connect that was refused leaves the socket unconnected, so the
/// next connect starts a new attempt instead of answering EALREADY.
#[test]
fn refused_blocking_connect_returns_socket_to_unconnected() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let server = listener(false, 46_101).unwrap();
    let sock = tcp();

    assert_eq!(connect(&sock, lo(46_102), false), Err(NetError::Econnrefused));
    assert!(is_init(&sock), "the refused connection is reaped");
    assert_eq!(sock.conn_state(), SS_UNCONNECTED);
    assert_eq!(*sock.local_port.lock(), None, "an implicit port is released");
    assert_eq!(*sock.peer.lock(), None);

    assert_eq!(connect(&sock, lo(46_101), true), Err(NetError::Einprogress));
    settle();
    let child = super::accept(&server).expect("the new attempt reached the listener").new_sock;
    close(&[&sock, &child, &server]);
}

/// A refused nonblocking connect is reported by the next connect, which
/// consumes the pending error; the one after it starts a new attempt.
#[test]
fn async_refusal_is_reported_once_then_connect_restarts() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let sock = tcp();

    assert_eq!(connect(&sock, lo(46_111), true), Err(NetError::Einprogress));
    assert_eq!(sock.conn_state(), SS_CONNECTING);
    settle();
    assert_eq!(connect(&sock, lo(46_111), true), Err(NetError::Econnrefused));
    assert!(!sock.error.has(), "the pending error is consumed");
    assert_eq!(sock.conn_state(), SS_UNCONNECTED);
    assert_eq!(connect(&sock, lo(46_111), true), Err(NetError::Einprogress));
    close(&[&sock]);
}

/// With the pending error already read through SO_ERROR, the reaping
/// connect has nothing to report but the abort.
#[test]
fn reaped_attempt_without_pending_error_is_connection_aborted() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let sock = tcp();

    assert_eq!(connect(&sock, lo(46_121), true), Err(NetError::Einprogress));
    settle();
    assert_eq!(sock.error.take(), syscall::errno::Errno::Econnrefused as i32);
    assert_eq!(connect(&sock, lo(46_121), true), Err(NetError::Econnaborted));
    assert_eq!(connect(&sock, lo(46_121), true), Err(NetError::Einprogress));
    close(&[&sock]);
}

/// A handshake still in flight answers EALREADY; the first connect after it
/// completes reports success, later ones EISCONN.
#[test]
fn completed_nonblocking_connect_reports_success_once() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let server = listener(false, 46_131).unwrap();
    let sock = tcp();

    assert_eq!(connect(&sock, lo(46_131), true), Err(NetError::Einprogress));
    if !matches!(super::connect_state::transport(&sock.kind.lock()),
        super::connect_state::Transport::Open)
    {
        assert_eq!(connect(&sock, lo(46_131), true), Err(NetError::Ealready));
    }
    settle();
    assert_eq!(connect(&sock, lo(46_131), true), Ok(()));
    assert_eq!(sock.conn_state(), SS_CONNECTED);
    assert_eq!(connect(&sock, lo(46_131), true), Err(NetError::Eisconn));
    let child = super::accept(&server).unwrap().new_sock;
    close(&[&sock, &child, &server]);
}

/// A listening socket is unconnected with a non-CLOSE transport: EISCONN.
#[test]
fn connect_on_listener_is_eisconn() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let server = listener(false, 46_141).unwrap();
    assert_eq!(connect(&server, lo(46_141), true), Err(NetError::Eisconn));
    close(&[&server]);
}

/// A port named by bind survives the failed attempt; an address too.
#[test]
fn bind_locked_name_survives_a_refused_connect() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let sock = tcp();
    super::bind(&sock, BoundAddr::Inet { ip: Ipv4Addr::LOOPBACK, port: 46_151 }).unwrap();

    assert_eq!(connect(&sock, lo(46_152), false), Err(NetError::Econnrefused));
    assert_eq!(*sock.local_port.lock(), Some(46_151));
    assert_eq!(*sock.local_ip.lock(), Ipv4Addr::LOOPBACK);
    close(&[&sock]);
}

/// An IPv6-only wildcard listener and an IPv4 wildcard listener share one
/// port, and an IPv4 connect reaches the IPv4 one.
#[test]
fn v6only_and_v4_wildcard_listeners_share_a_port() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let v6 = listener(true, 46_161).unwrap();
    let v4 = listener(false, 46_161).unwrap();
    let sock = tcp();

    assert_eq!(connect(&sock, lo(46_161), true), Err(NetError::Einprogress));
    settle();
    let child = super::accept(&v4).expect("the IPv4 listener took the connection").new_sock;
    close(&[&sock, &child, &v4, &v6]);
}

/// `connect(::)` means loopback: the peer and the published source are ::1.
/// A disconnect forgets the source, and an IPv4 `0.0.0.0` connect through
/// the same socket names mapped loopback on both ends.
#[test]
fn udp6_connect_to_unspecified_is_loopback_and_publishes_source() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let sock = Arc::new(InetSocket::new_udp6());
    let mapped_lo = Ipv6Addr::from_v4_mapped(Ipv4Addr::LOOPBACK);

    connect(&sock, RemoteAddr::Inet6 { ip: Ipv6Addr::ANY, port: 4114, scope_id: 0 }, false).unwrap();
    assert_eq!(*sock.peer6.lock(), Some((Ipv6Addr::LOOPBACK, 4114)));
    assert_eq!(*sock.local_ip6.lock(), Ipv6Addr::LOOPBACK);

    connect(&sock, RemoteAddr::Unspec, false).unwrap();
    assert_eq!(*sock.local_ip6.lock(), Ipv6Addr::ANY);

    connect(&sock, RemoteAddr::Inet { ip: Ipv4Addr::ANY, port: 4114 }, false).unwrap();
    assert_eq!(*sock.peer6.lock(), Some((mapped_lo, 4114)));
    assert_eq!(*sock.local_ip6.lock(), mapped_lo);
    close(&[&sock]);
}
