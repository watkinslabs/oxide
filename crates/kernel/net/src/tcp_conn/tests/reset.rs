use super::*;

#[test]
fn rst_without_ack_is_ignored_in_syn_sent() {
    let lo = crate::addr::Ipv4Addr::LOOPBACK;
    let mut conn = TcpConn::new_client(ep(lo, 5000), ep(lo, 80), 1000);
    let _ = conn.active_open().unwrap();
    let mut buf = alloc::vec![0u8; crate::tcp_hdr::TCP_HDR_MIN_LEN];
    let mut h = crate::tcp_hdr::TcpHdr {
        src_port: 80,
        dst_port: 5000,
        seq: 0,
        ack: 0,
        data_offset: 5,
        flags: crate::tcp_hdr::flags::RST,
        window: 0,
        checksum: 0,
        urg_ptr: 0,
    };
    h.build_into(lo, lo, &mut buf);
    assert_eq!(conn.input(lo_ip(), lo_ip(), &buf).unwrap(), None);
    assert_eq!(conn.state, crate::tcp_state::TcpState::SynSent);
}

#[test]
fn valid_rst_closes_syn_sent() {
    let lo = crate::addr::Ipv4Addr::LOOPBACK;
    let mut conn = TcpConn::new_client(ep(lo, 5000), ep(lo, 80), 1000);
    let _ = conn.active_open().unwrap();
    let mut buf = alloc::vec![0u8; crate::tcp_hdr::TCP_HDR_MIN_LEN];
    let mut h = crate::tcp_hdr::TcpHdr {
        src_port: 80, dst_port: 5000, seq: 0, ack: 1001,
        data_offset: 5, flags: crate::tcp_hdr::flags::RST | crate::tcp_hdr::flags::ACK,
        window: 0, checksum: 0, urg_ptr: 0,
    };
    h.build_into(lo, lo, &mut buf);
    assert!(matches!(conn.input(lo_ip(), lo_ip(), &buf),
        Err(crate::tcp_conn::TcpConnError::Reset)));
    assert_eq!(conn.state, crate::tcp_state::TcpState::Closed);
}
#[test]
fn stale_rst_is_ignored_in_established() {
    let lo = crate::addr::Ipv4Addr::LOOPBACK;
    let mut conn = TcpConn::new_client(ep(lo, 5000), ep(lo, 80), 1000);
    conn.state = crate::tcp_state::TcpState::Established;
    conn.rcv_nxt = 10_000;
    let mut buf = alloc::vec![0u8; crate::tcp_hdr::TCP_HDR_MIN_LEN];
    let mut h = crate::tcp_hdr::TcpHdr {
        src_port: 80, dst_port: 5000, seq: 9_000, ack: 0,
        data_offset: 5, flags: crate::tcp_hdr::flags::RST,
        window: 0, checksum: 0, urg_ptr: 0,
    };
    h.build_into(lo, lo, &mut buf);
    assert_eq!(conn.input(lo_ip(), lo_ip(), &buf).unwrap(), None);
    assert_eq!(conn.state, crate::tcp_state::TcpState::Established);
}

fn rst_at(conn: &mut TcpConn, seq: u32) -> Result<Option<alloc::vec::Vec<u8>>, TcpConnError> {
    let lo = crate::addr::Ipv4Addr::LOOPBACK;
    let mut buf = alloc::vec![0u8; crate::tcp_hdr::TCP_HDR_MIN_LEN];
    let mut h = crate::tcp_hdr::TcpHdr {
        src_port: 80, dst_port: 5000, seq, ack: 0,
        data_offset: 5, flags: crate::tcp_hdr::flags::RST,
        window: 0, checksum: 0, urg_ptr: 0,
    };
    h.build_into(lo, lo, &mut buf);
    conn.input(lo_ip(), lo_ip(), &buf)
}

// RFC 5961 §3.2: a reset in the window but not at RCV.NXT is answered with a
// challenge ACK (seq SND.NXT, ack RCV.NXT) and the connection stays; the
// window arithmetic holds across the sequence wrap.
#[test]
fn in_window_rst_across_wrap_draws_a_challenge_ack() {
    let lo = crate::addr::Ipv4Addr::LOOPBACK;
    let mut conn = TcpConn::new_client(ep(lo, 5000), ep(lo, 80), 1000);
    conn.state = crate::tcp_state::TcpState::Established;
    conn.rcv_nxt = u32::MAX - 4;
    let ack = rst_at(&mut conn, 2).unwrap().expect("challenge acknowledgement");
    let hdr = crate::tcp_hdr::parse_prevalidated(&ack).unwrap();
    assert_eq!(hdr.flags & (crate::tcp_hdr::flags::ACK | crate::tcp_hdr::flags::RST),
        crate::tcp_hdr::flags::ACK);
    assert_eq!(hdr.ack, u32::MAX - 4);
    assert_eq!(conn.state, crate::tcp_state::TcpState::Established);
    // Rate limited: a second one inside the interval is not answered.
    assert_eq!(rst_at(&mut conn, 3).unwrap(), None);
    assert!(matches!(rst_at(&mut conn, u32::MAX - 4), Err(TcpConnError::Reset)));
    assert_eq!(conn.state, crate::tcp_state::TcpState::Closed);
}

// After the peer's FIN consumed RCV.NXT - 1, a reset at that sequence is
// still exact in CLOSE-WAIT, LAST-ACK and CLOSING, and only there.
#[test]
fn rst_at_the_fin_sequence_resets_only_after_the_fin() {
    use crate::tcp_state::TcpState;
    let lo = crate::addr::Ipv4Addr::LOOPBACK;
    for (state, resets) in [(TcpState::CloseWait, true), (TcpState::LastAck, true),
        (TcpState::Closing, true), (TcpState::Established, false), (TcpState::FinWait2, false)]
    {
        let mut conn = TcpConn::new_client(ep(lo, 5000), ep(lo, 80), 1000);
        conn.state = state;
        conn.rcv_nxt = 10_000;
        let got = rst_at(&mut conn, 9_999);
        assert_eq!(matches!(got, Err(TcpConnError::Reset)), resets, "{state:?}");
    }
}

// TIME-WAIT is killed by an exact reset without reporting to anyone, and
// ignores any other.
#[test]
fn time_wait_rst_kills_silently_only_when_exact() {
    let lo = crate::addr::Ipv4Addr::LOOPBACK;
    let mut conn = TcpConn::new_client(ep(lo, 5000), ep(lo, 80), 1000);
    conn.state = crate::tcp_state::TcpState::TimeWait;
    conn.rcv_nxt = 10_000;
    assert_eq!(rst_at(&mut conn, 10_001).unwrap(), None);
    assert_eq!(conn.state, crate::tcp_state::TcpState::TimeWait);
    assert_eq!(rst_at(&mut conn, 10_000).unwrap(), None);
    assert_eq!(conn.state, crate::tcp_state::TcpState::Closed);
}

// Errno each state reports for a reset: refused while connecting, EPIPE in
// CLOSE-WAIT, nothing for TIME-WAIT, connection reset otherwise.
#[test]
fn reset_errno_follows_the_state_it_arrived_in() {
    use crate::tcp_state::TcpState;
    use syscall::errno::Errno;
    assert_eq!(crate::tcp_conn::io::reset_errno(TcpState::SynSent), Some(Errno::Econnrefused));
    assert_eq!(crate::tcp_conn::io::reset_errno(TcpState::CloseWait), Some(Errno::Epipe));
    assert_eq!(crate::tcp_conn::io::reset_errno(TcpState::TimeWait), None);
    for state in [TcpState::Established, TcpState::FinWait1, TcpState::FinWait2,
        TcpState::Closing, TcpState::LastAck, TcpState::SynRecv] {
        assert_eq!(crate::tcp_conn::io::reset_errno(state), Some(Errno::Econnreset), "{state:?}");
    }
}
