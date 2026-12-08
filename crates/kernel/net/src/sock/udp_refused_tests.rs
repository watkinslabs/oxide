// Connected UDP to a closed loopback port: the send provokes a port
// unreachable that the same socket holds as its pending error (the input
// `poll` turns into POLLERR, which `select` reports readable), then returns
// as ECONNREFUSED from the next receive, which clears it.

use super::*;
use alloc::sync::Arc;

use crate::send_control::SendControl;
use crate::sock_io::{recvfrom_opts, RecvOptions};

const CLOSED_PORT: u16 = 47_323;
const RECV_LEN: usize = 64;

fn send_one(sock: &InetSocket) {
    let autobind = crate::landlock_addr::admit_udp_send_autobind(sock).unwrap();
    assert_eq!(super::send::sendto(sock, b"x", None, SenderCreds::default(),
        &SendControl::default(), Some(&autobind)), Ok(1));
}

fn assert_refused_then_clear(sock: &InetSocket) {
    assert!(sock.has_pending_recv_error(), "the send's port unreachable is pending");
    assert_eq!(crate::socket_error::error_poll_mask(sock.has_pending_recv_error(),
        sock.has_extended_error(), false, true), vfs::POLL_ERR);
    assert_eq!(recvfrom_opts(sock, RECV_LEN, RecvOptions::default()).err(),
        Some(NetError::Econnrefused));
    assert!(!sock.has_pending_recv_error(), "the receive consumed the error");
    assert_eq!(recvfrom_opts(sock, RECV_LEN, RecvOptions::default()).err(),
        Some(NetError::Eagain));
}

#[test]
fn connected_udp4_to_closed_loopback_port_reports_econnrefused() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let sock = Arc::new(InetSocket::new_udp());
    connect(&sock, RemoteAddr::Inet { ip: Ipv4Addr::LOOPBACK, port: CLOSED_PORT }, false)
        .unwrap();
    for _ in 0..2 {
        send_one(&sock);
        assert_refused_then_clear(&sock);
    }
}

#[test]
fn connected_udp6_to_closed_loopback_port_reports_econnrefused() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let _loopback = crate::global_stack().register_loopback();
    let sock = Arc::new(InetSocket::new_udp6());
    connect(&sock, RemoteAddr::Inet6 { ip: crate::Ipv6Addr::LOOPBACK, port: CLOSED_PORT,
        scope_id: 0 }, false).unwrap();
    for _ in 0..2 {
        send_one(&sock);
        assert_refused_then_clear(&sock);
    }
}
