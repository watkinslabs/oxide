use super::*;

#[test]
fn udp_af_unspec_connect_clears_peer() {
    let sock = alloc::sync::Arc::new(InetSocket::new_udp());
    connect(&sock, RemoteAddr::Inet { ip: Ipv4Addr::LOOPBACK, port: 53 }, false).unwrap();
    assert_eq!(*sock.peer.lock(), Some((Ipv4Addr::LOOPBACK, 53)));

    connect(&sock, RemoteAddr::Unspec, false).unwrap();

    assert_eq!(*sock.peer.lock(), None);
}

#[test]
fn unix_dgram_af_unspec_connect_clears_peer() {
    let sock = alloc::sync::Arc::new(InetSocket::new_unix_dgram());
    let addr = crate::UnixAddr::from_sockaddr_path(b"\0svc".to_vec());
    let other = crate::UnixDgramQueue::new();
    if let SockKind::UnixDgram(q) = &*sock.kind.lock() {
        q.set_peer(addr, other.id());
    } else {
        panic!("expected unix dgram socket");
    }

    connect(&sock, RemoteAddr::Unspec, false).unwrap();

    let cleared = match &*sock.kind.lock() {
        SockKind::UnixDgram(q) => q.peer().is_none(),
        _ => panic!("expected unix dgram socket"),
    };
    assert!(cleared);
}

#[test]
fn fresh_tcp_af_unspec_connect_is_a_successful_noop() {
    let sock = alloc::sync::Arc::new(InetSocket::new_tcp());
    connect(&sock, RemoteAddr::Unspec, false).unwrap();
    assert!(matches!(*sock.kind.lock(), SockKind::TcpInit));
}

#[test]
fn connected_stream_connect_returns_eisconn() {
    let sock = alloc::sync::Arc::new(InetSocket::new_tcp());
    let local = crate::Endpoint { ip: crate::addr::IpAddr::V4(Ipv4Addr::LOOPBACK), port: 40000 };
    let remote = crate::Endpoint { ip: crate::addr::IpAddr::V4(Ipv4Addr::LOOPBACK), port: 80 };
    let mut conn = crate::TcpConn::new_client(local, remote, 1);
    conn.state = crate::tcp_state::TcpState::Established;
    *sock.kind.lock() = SockKind::TcpConn(alloc::sync::Arc::new(TcpEntry::new(conn)));

    assert_eq!(
        connect(&sock, RemoteAddr::Inet { ip: Ipv4Addr::LOOPBACK, port: 80 }, false),
        Err(NetError::Eisconn),
    );
}
