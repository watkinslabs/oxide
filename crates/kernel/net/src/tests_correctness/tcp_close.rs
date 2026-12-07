// Close half of the TCP state machine: FIN-WAIT-1/2, CLOSING, LAST-ACK,
// TIME-WAIT, orphan close and the readiness each state publishes. Two real
// connections exchange the segments they emit; observed behaviour is the
// RFC 9293 state diagram plus RFC 5961 reset admission.

use super::*;
use crate::tcp_conn::TcpConnError;
use crate::tcp_hdr::flags;

type Seg = Vec<u8>;

fn feed(dst: &mut TcpConn, seg: &[u8]) -> Result<Option<Seg>, TcpConnError> {
    dst.input(lo_ip(), lo_ip(), seg)
}

fn hdr(seg: &[u8]) -> TcpHdr { crate::tcp_hdr::parse_prevalidated(seg).unwrap() }

/// Client (port 5000) and server (port 80), both ESTABLISHED.
fn pair() -> (TcpConn, TcpConn) {
    let mut c = TcpConn::new_client(ep(lo(), 5000), ep(lo(), 80), 1000);
    let mut s = TcpConn::new_listener(ep(lo(), 80));
    let syn = c.active_open().unwrap();
    let synack = feed(&mut s, &syn).unwrap().unwrap();
    let ack = feed(&mut c, &synack).unwrap().unwrap();
    assert_eq!(feed(&mut s, &ack).unwrap(), None);
    assert_eq!((c.state, s.state), (TcpState::Established, TcpState::Established));
    (c, s)
}

/// A segment from `from`'s side with explicit fields. # C: O(payload)
fn craft(from: &TcpConn, seq: u32, ack: u32, bits: u8, payload: &[u8]) -> Seg {
    let mut buf = alloc::vec![0u8; TCP_HDR_MIN_LEN + payload.len()];
    buf[TCP_HDR_MIN_LEN..].copy_from_slice(payload);
    let mut h = TcpHdr {
        src_port: from.local.port, dst_port: from.remote.port, seq, ack,
        data_offset: 5, flags: bits, window: 65535, checksum: 0, urg_ptr: 0,
    };
    h.build_into(lo(), lo(), &mut buf);
    buf
}

/// Active close: client FIN, server ACK -> FIN-WAIT-2; server FIN, client
/// ACK -> TIME-WAIT; that ACK closes LAST-ACK.
#[test]
fn active_close_walks_fin_wait_2_into_time_wait() {
    let (mut c, mut s) = pair();
    let fin = c.shutdown_write().unwrap().unwrap().pop().unwrap();
    assert_eq!(c.state, TcpState::FinWait1);
    let ack = feed(&mut s, &fin).unwrap().unwrap();
    assert_eq!(s.state, TcpState::CloseWait);
    assert_eq!(feed(&mut c, &ack).unwrap(), None);
    assert_eq!(c.state, TcpState::FinWait2, "the ACK of our FIN leaves FIN-WAIT-1");
    assert!(c.retx_q.is_empty());
    let sfin = s.local_close().unwrap().pop().unwrap();
    assert_eq!(s.state, TcpState::LastAck);
    c.tw_start_ns = u64::MAX;
    let last = feed(&mut c, &sfin).unwrap().unwrap();
    assert_eq!(c.state, TcpState::TimeWait);
    assert_ne!(c.tw_start_ns, u64::MAX, "TIME-WAIT hold starts on entry, not at FIN-WAIT-2");
    assert_eq!(feed(&mut s, &last).unwrap(), None);
    assert_eq!(s.state, TcpState::Closed);
}

/// The ACK of our FIN and the peer's FIN in one segment: FIN-WAIT-1 ->
/// FIN-WAIT-2 -> TIME-WAIT, never CLOSING.
#[test]
fn fin_ack_with_peer_fin_goes_straight_to_time_wait() {
    let (mut c, mut s) = pair();
    let fin = c.local_close().unwrap().pop().unwrap();
    assert_eq!(c.state, TcpState::FinWait1);
    let _ = fin;
    let finack = craft(&s, s.snd_nxt, c.snd_nxt, flags::FIN | flags::ACK, &[]);
    assert!(feed(&mut c, &finack).unwrap().is_some());
    assert_eq!(c.state, TcpState::TimeWait);
}

/// Simultaneous close: each side sees the other's FIN while its own is
/// unacknowledged (CLOSING), then the ACK of its FIN (TIME-WAIT).
#[test]
fn simultaneous_close_passes_closing_into_time_wait() {
    let (mut c, mut s) = pair();
    let cfin = c.local_close().unwrap().pop().unwrap();
    let sfin = s.local_close().unwrap().pop().unwrap();
    let cack = feed(&mut c, &sfin).unwrap().unwrap();
    let sack = feed(&mut s, &cfin).unwrap().unwrap();
    assert_eq!((c.state, s.state), (TcpState::Closing, TcpState::Closing));
    assert_eq!(feed(&mut c, &sack).unwrap(), None);
    assert_eq!(feed(&mut s, &cack).unwrap(), None);
    assert_eq!((c.state, s.state), (TcpState::TimeWait, TcpState::TimeWait));
}

/// In CLOSING the peer's FIN retransmission (our ACK was lost) still carries
/// the ACK of our FIN: it is applied, not discarded as an old duplicate.
#[test]
fn closing_applies_the_ack_on_a_retransmitted_fin() {
    let (mut c, mut s) = pair();
    let _cfin = c.local_close().unwrap();
    let sfin = s.local_close().unwrap().pop().unwrap();
    feed(&mut c, &sfin).unwrap();
    assert_eq!(c.state, TcpState::Closing);
    let h = hdr(&sfin);
    let refin = craft(&s, h.seq, c.snd_nxt, flags::FIN | flags::ACK, &[]);
    assert_eq!(feed(&mut c, &refin).unwrap(), None);
    assert_eq!(c.state, TcpState::TimeWait);
}

/// A FIN sent with nothing else queued is on the retransmit queue and goes
/// out again when the timer expires; the peer's ACK retires it.
#[test]
fn bare_fin_is_retransmitted_until_acknowledged() {
    let (mut c, mut s) = pair();
    let fin = c.local_close().unwrap().pop().unwrap();
    assert_eq!(c.retx_q.len(), 1);
    let again = c.retransmit_due(c.rto_ns);
    assert_eq!(again.len(), 1);
    let h = hdr(&again[0]);
    assert_eq!((h.flags & flags::FIN, h.seq), (flags::FIN, hdr(&fin).seq));
    let ack = feed(&mut s, &again[0]).unwrap().unwrap();
    feed(&mut c, &ack).unwrap();
    assert!(c.retx_q.is_empty());
    assert_eq!(c.state, TcpState::FinWait2);
}

/// TIME-WAIT answers a retransmitted FIN with an ACK and restarts its hold;
/// the exact next empty segment restarts the hold without an answer.
#[test]
fn time_wait_reacks_a_retransmitted_fin() {
    let (mut c, mut s) = pair();
    let fin = c.local_close().unwrap().pop().unwrap();
    let ack = feed(&mut s, &fin).unwrap().unwrap();
    feed(&mut c, &ack).unwrap();
    let sfin = s.local_close().unwrap().pop().unwrap();
    feed(&mut c, &sfin).unwrap();
    assert_eq!(c.state, TcpState::TimeWait);
    c.tw_start_ns = u64::MAX;
    let reack = feed(&mut c, &sfin).unwrap().expect("TIME-WAIT re-acknowledges the FIN");
    assert_eq!(hdr(&reack).ack, c.rcv_nxt);
    assert_ne!(c.tw_start_ns, u64::MAX, "the hold restarts");
    assert_eq!(c.state, TcpState::TimeWait);
}

/// A SYN above RCV.NXT recycles a TIME-WAIT 4-tuple for the listener; an old
/// one is answered with an ACK.
#[test]
fn time_wait_hands_a_newer_syn_to_the_listener() {
    let (mut c, s) = pair();
    c.state = TcpState::TimeWait;
    let old = craft(&s, c.rcv_nxt.wrapping_sub(10), 0, flags::SYN, &[]);
    assert!(feed(&mut c, &old).unwrap().is_some());
    assert_eq!(c.state, TcpState::TimeWait);
    let newer = craft(&s, c.rcv_nxt.wrapping_add(100_000), 0, flags::SYN, &[]);
    assert!(matches!(feed(&mut c, &newer), Err(TcpConnError::TimeWaitSyn)));
    assert_eq!(c.state, TcpState::TimeWait, "the caller decides whether a listener takes it");
    assert_eq!(hdr(&c.time_wait_syn_unclaimed(0)).flags & flags::ACK, flags::ACK, "unclaimed: acknowledged");
}

/// Closing with unread received data aborts: one RST|ACK at SND.NXT, which
/// the peer accepts as an exact reset.
#[test]
fn close_with_unread_data_resets_the_peer() {
    let (mut c, mut s) = pair();
    let data = craft(&c, c.snd_nxt, c.rcv_nxt, flags::ACK | flags::PSH, b"unread");
    feed(&mut s, &data).unwrap();
    assert_eq!(s.recv_buf.len, 6);
    let mut out = s.drop_close();
    assert_eq!(s.state, TcpState::Closed);
    let rst = out.pop().unwrap();
    assert_eq!(hdr(&rst).flags & (flags::RST | flags::FIN), flags::RST);
    assert!(matches!(feed(&mut c, &rst), Err(TcpConnError::Reset)));
}

/// `SO_LINGER {1, 0}`: the abortive reset is sequence-exact at the peer.
#[test]
fn linger_zero_reset_is_exact_at_the_peer() {
    let (mut c, mut s) = pair();
    let rst = c.linger_abort().pop().unwrap();
    assert_eq!(c.state, TcpState::Closed);
    assert!(matches!(feed(&mut s, &rst), Err(TcpConnError::Reset)));
}

/// An orphan in FIN-WAIT-2 refuses new data with a reset; a socket that is
/// only write-shut keeps receiving.
#[test]
fn orphan_fin_wait_2_answers_data_with_reset() {
    let (mut c, mut s) = pair();
    let fin = c.shutdown_write().unwrap().unwrap().pop().unwrap();
    let ack = feed(&mut s, &fin).unwrap().unwrap();
    feed(&mut c, &ack).unwrap();
    assert_eq!(c.state, TcpState::FinWait2);
    let data = craft(&s, s.snd_nxt, s.rcv_nxt, flags::ACK | flags::PSH, b"more");
    feed(&mut c, &data).unwrap();
    assert_eq!(c.recv_buf.len, 4, "half-closed socket still receives");
    assert_eq!(c.recv(4), b"more");
    assert!(c.drop_close().is_empty());
    assert_eq!(c.state, TcpState::FinWait2);
    let late = craft(&s, s.snd_nxt.wrapping_add(4), s.rcv_nxt, flags::ACK | flags::PSH, b"late");
    assert!(matches!(feed(&mut c, &late), Err(TcpConnError::AbortOnData)));
    assert_eq!(c.state, TcpState::Closed);
}

/// Receive shutdown alone (`SHUT_RD`) has the same effect in FIN-WAIT.
#[test]
fn receive_shut_fin_wait_answers_data_with_reset() {
    let (mut c, mut s) = pair();
    let fin = c.shutdown_write().unwrap().unwrap().pop().unwrap();
    let ack = feed(&mut s, &fin).unwrap().unwrap();
    feed(&mut c, &ack).unwrap();
    c.rcv_shutdown = true;
    let data = craft(&s, s.snd_nxt, s.rcv_nxt, flags::ACK | flags::PSH, b"x");
    assert!(matches!(feed(&mut c, &data), Err(TcpConnError::AbortOnData)));
    assert_eq!(c.state, TcpState::Closed);
}

/// The orphan FIN-WAIT-2 hold starts at close, and a negative `TCP_LINGER2`
/// (stored as zero) resets instead of holding.
#[test]
fn orphan_fin_wait_2_hold_and_negative_linger2() {
    let (mut c, mut s) = pair();
    let fin = c.shutdown_write().unwrap().unwrap().pop().unwrap();
    let ack = feed(&mut s, &fin).unwrap().unwrap();
    feed(&mut c, &ack).unwrap();
    assert_eq!(c.tw_start_ns, 0, "a held-open FIN-WAIT-2 has no hold");
    assert!(c.drop_close().is_empty());
    assert!(c.orphan && c.tw_start_ns != 0);
    // Unset TCP_LINGER2 holds for the namespace's tcp_fin_timeout.
    let sysctl = 42_000_000_000;
    assert_eq!(c.fin_time_ns(sysctl), sysctl);
    assert!(!c.linger2_expired(c.tw_start_ns, c.tw_start_ns + sysctl - 1, sysctl));
    assert!(c.linger2_expired(c.tw_start_ns, c.tw_start_ns + sysctl, sysctl));
    // Never shorter than 3.5 retransmit timeouts.
    assert_eq!(c.fin_time_ns(1), (c.rto_ns << 2) - (c.rto_ns >> 1));
    let (mut c, mut s) = pair();
    let fin = c.shutdown_write().unwrap().unwrap().pop().unwrap();
    let ack = feed(&mut s, &fin).unwrap().unwrap();
    feed(&mut c, &ack).unwrap();
    c.linger2_ns = 0;
    let rst = c.drop_close().pop().expect("negative linger2 resets");
    assert_ne!(hdr(&rst).flags & flags::RST, 0);
    assert_eq!(c.state, TcpState::Closed);
}

/// An orphan with a negative `TCP_LINGER2` closes when its FIN is
/// acknowledged rather than entering FIN-WAIT-2.
#[test]
fn orphan_fin_wait_1_with_negative_linger2_closes_on_fin_ack() {
    let (mut c, mut s) = pair();
    c.linger2_ns = 0;
    let fin = c.drop_close().pop().unwrap();
    assert_eq!(c.state, TcpState::FinWait1);
    let ack = feed(&mut s, &fin).unwrap().unwrap();
    assert!(matches!(feed(&mut c, &ack), Err(TcpConnError::AbortOnData)));
    assert_eq!(c.state, TcpState::Closed);
}

/// `tcp_poll` readiness from the shutdown each state implies.
#[test]
fn close_states_publish_linux_readiness() {
    use crate::tcp_state::shutdown_poll_mask;
    let rd = vfs::POLL_IN | vfs::POLL_RDHUP;
    let wr = vfs::POLL_OUT | vfs::POLL_WRNORM;
    assert_eq!(shutdown_poll_mask(TcpState::Established), 0);
    assert_eq!(shutdown_poll_mask(TcpState::FinWait1), wr);
    assert_eq!(shutdown_poll_mask(TcpState::FinWait2), wr);
    assert_eq!(shutdown_poll_mask(TcpState::CloseWait), rd);
    for state in [TcpState::Closing, TcpState::LastAck, TcpState::TimeWait, TcpState::Closed] {
        assert_eq!(shutdown_poll_mask(state), rd | wr | vfs::POLL_HUP, "{state:?}");
    }
}

/// Through the stack: the server closes first and holds TIME-WAIT; a newer
/// SYN on that 4-tuple releases it and reaches the listener.
#[test]
fn stack_time_wait_syn_reaches_the_listener() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let stack = NetStack::new();
    let (iface, lo_dev) = stack.register_loopback();
    let listener = stack.tcp_listen(lo(), 93, true).unwrap();
    let client = stack.tcp_connect(lo(), 50_093, lo(), 93).unwrap();
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    let server = stack.tcp_accept(&listener).expect("handshake");
    stack.tcp_shutdown(&server, true).unwrap();
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    assert_eq!(server.conn.lock().state, TcpState::FinWait2);
    assert_eq!(client.conn.lock().state, TcpState::CloseWait);
    stack.tcp_shutdown(&client, true).unwrap();
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    assert_eq!(server.conn.lock().state, TcpState::TimeWait);
    assert_eq!(client.conn.lock().state, TcpState::Closed);
    let key = crate::stack::TcpKey { local_ip: lo_ip(), local_port: 93,
        remote_ip: lo_ip(), remote_port: 50_093 };
    let seq = server.conn.lock().rcv_nxt.wrapping_add(100_000);
    let mut syn = alloc::vec![0u8; TCP_HDR_MIN_LEN];
    let mut h = TcpHdr { src_port: 50_093, dst_port: 93, seq, ack: 0, data_offset: 5,
        flags: flags::SYN, window: 65535, checksum: 0, urg_ptr: 0 };
    h.build_into(lo(), lo(), &mut syn);
    stack.deliver_tcp_packet(0, iface, lo_ip(), lo_ip(), &syn, &syn).unwrap();
    assert_eq!(server.conn.lock().state, TcpState::Closed);
    let slot = stack.inet_tables(0).tcp_conns.lock().get(&key).cloned();
    assert!(slot.is_some_and(|slot| slot.sock().is_none_or(|e| !alloc::sync::Arc::ptr_eq(e, &server))),
        "the 4-tuple now belongs to the listener's new request");
}

/// The owner of a socket whose connection entered TIME-WAIT sees CLOSE.
#[test]
fn time_wait_is_closed_to_the_owner() {
    use crate::tcp_state::owner_state;
    assert_eq!(owner_state(TcpState::TimeWait), TcpState::Closed);
    assert_eq!(owner_state(TcpState::FinWait2), TcpState::FinWait2);
}

/// A SYN to a port nobody listens on is answered with RST|ACK acknowledging
/// it, so the connect fails with ECONNREFUSED at once; a reset is never
/// answered.
#[test]
fn no_socket_reply_follows_the_offending_segment() {
    use crate::stack::no_socket_reply as tcp_reset_reply;
    let syn = TcpHdr { src_port: 5000, dst_port: 1, seq: 41, ack: 0, data_offset: 5,
        flags: flags::SYN, window: 0, checksum: 0, urg_ptr: 0 };
    assert_eq!(tcp_reset_reply(&syn, 0), Some((0, 42, flags::RST | flags::ACK)));
    let ack = TcpHdr { flags: flags::ACK | flags::PSH, ack: 900, ..syn };
    assert_eq!(tcp_reset_reply(&ack, 10), Some((900, 0, flags::RST)));
    let rst = TcpHdr { flags: flags::RST, ..syn };
    assert_eq!(tcp_reset_reply(&rst, 0), None);
}

/// Through the stack: connecting to a closed loopback port is refused by
/// the reset the SYN draws.
#[test]
fn stack_connect_to_closed_port_is_refused() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let stack = NetStack::new();
    let (iface, lo_dev) = stack.register_loopback();
    let client = stack.tcp_connect(lo(), 50_094, lo(), 94).unwrap();
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    assert_eq!(client.conn.lock().state, TcpState::Closed);
    assert_eq!(client.error_snapshot(), syscall::errno::Errno::Econnrefused as i32);
}

/// Closing a socket whose SYN is unanswered sends nothing and leaves the
/// connection CLOSED; closing a SYN-RECV request still resets it.
#[test]
fn close_in_syn_sent_sends_no_reset() {
    let mut c = TcpConn::new_client(ep(lo(), 5000), ep(lo(), 80), 1000);
    c.active_open().unwrap();
    assert_eq!(c.state, TcpState::SynSent);
    assert!(c.drop_close().is_empty());
    assert_eq!(c.state, TcpState::Closed);

    let mut r = TcpConn::new_client(ep(lo(), 5001), ep(lo(), 80), 1000);
    r.state = TcpState::SynRecv;
    let rst = r.drop_close().pop().expect("a request torn down is reset");
    assert_ne!(hdr(&rst).flags & flags::RST, 0);
}
