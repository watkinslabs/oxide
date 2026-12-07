// B1454: passive open's third ACK. Linux `tcp_rcv_state_process`
// runs `tcp_ack` — hence
// `tcp_clean_rtx_queue` — BEFORE the `case TCP_SYN_RECV:` arm, and that arm
// then installs `tp->snd_una` AND
// `tp->snd_wnd = ntohs(th->window) << tp->rx_opt.snd_wscale`.
//
// Skipping the retransmit-queue trim leaves the SYN-ACK unacked forever, so
// `output`'s Nagle guard (`!nodelay && !retx_q.is_empty() && send_buf < mss`)
// holds every sub-MSS write on an accepted socket until some unrelated inbound
// segment triggers the `nodelay=true` post-input drain. That is the
// `tcp_recv_sarestart` differential divergence: a parked TCP receiver is never
// roused because the peer's bytes are never transmitted.

use super::*;

const PEER_SEQ: u32 = 0x3000_0000;
const PEER_WSCALE: u8 = 7;
const THIRD_ACK_WINDOW: u16 = 501;

fn build_syn(seq: u32, window: u16, wscale: Option<u8>) -> Vec<u8> {
    let opts_len = 4 + if wscale.is_some() { 4 } else { 0 };
    let mut buf = alloc::vec![0u8; TCP_HDR_MIN_LEN + opts_len];
    let mut i = TCP_HDR_MIN_LEN;
    buf[i] = opt::MSS; buf[i + 1] = 4;
    buf[i + 2..i + 4].copy_from_slice(&1460u16.to_be_bytes());
    i += 4;
    if let Some(s) = wscale {
        buf[i] = opt::NOP; i += 1;
        buf[i] = opt::WSCALE; buf[i + 1] = 3; buf[i + 2] = s;
    }
    let mut h = TcpHdr {
        src_port: 5000, dst_port: 80,
        seq, ack: 0,
        data_offset: ((TCP_HDR_MIN_LEN + opts_len) / 4) as u8,
        flags: crate::tcp_hdr::flags::SYN,
        window, checksum: 0, urg_ptr: 0,
    };
    h.build_into(lo(), lo(), &mut buf);
    buf
}

fn build_third_ack(seq: u32, ack: u32, window: u16) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; TCP_HDR_MIN_LEN];
    let mut h = TcpHdr {
        src_port: 5000, dst_port: 80,
        seq, ack,
        data_offset: 5,
        flags: crate::tcp_hdr::flags::ACK,
        window, checksum: 0, urg_ptr: 0,
    };
    h.build_into(lo(), lo(), &mut buf);
    buf
}

/// Drive `Listen -> SynRecv -> Established` the way the demux does.
fn passive_established() -> TcpConn {
    let mut c = TcpConn::new_listener(ep(lo(), 80));
    let syn = build_syn(PEER_SEQ, 65535, Some(PEER_WSCALE));
    let synack = c.input(lo_ip(), lo_ip(), &syn).expect("SYN accepted");
    assert!(synack.is_some(), "passive open answers the SYN with a SYN-ACK");
    assert_eq!(c.state, TcpState::SynRecv);
    assert_eq!(c.retx_q.len(), 1, "the SYN-ACK is queued for retransmission");
    let third = build_third_ack(PEER_SEQ.wrapping_add(1), c.snd_nxt, THIRD_ACK_WINDOW);
    let _ = c.input(lo_ip(), lo_ip(), &third).expect("third ACK accepted");
    assert_eq!(c.state, TcpState::Established);
    c
}

#[test]
fn b1454_third_ack_retires_the_syn_ack_from_the_retransmit_queue() {
    let c = passive_established();
    assert!(c.retx_q.is_empty(),
        "`tcp_ack` runs before the TCP_SYN_RECV arm: the third ACK acknowledges \
         the SYN-ACK, so an established passive conn owns no unacked bytes");
    assert_eq!(c.snd_una, c.snd_nxt, "everything sent has been acknowledged");
}

#[test]
fn b1454_third_ack_installs_the_peer_scaled_send_window() {
    let c = passive_established();
    // `tp->snd_wnd = ntohs(th->window) << tp->rx_opt.snd_wscale` — the SYN's
    // window was unscaled, the third ACK's is scaled by the peer's factor.
    assert_eq!(c.snd_wnd, (THIRD_ACK_WINDOW as u32) << PEER_WSCALE);
}

#[test]
fn b1454_nagle_does_not_hold_the_first_write_on_an_accepted_conn() {
    let mut c = passive_established();
    c.send(b"hello");
    // nodelay=false is the default socket state the differential probe uses.
    // With no unacknowledged data in flight, Nagle must transmit immediately.
    let segs = c.output(1500, false, false);
    assert_eq!(segs.len(), 1,
        "an idle conn has nothing in flight, so Nagle cannot hold a sub-MSS write");
    assert!(c.send_buf.is_empty(), "output must drain the accepted bytes");
}

#[test]
fn b1454_loopback_accepted_socket_delivers_a_small_nagle_write() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let stack = NetStack::new();
    let (iface, lo_dev) = stack.register_loopback();
    let listener = stack.tcp_listen(lo(), 93, true).unwrap();
    let client = stack.tcp_connect(lo(), 50_093, lo(), 93).unwrap();
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    let server = stack.tcp_accept(&listener).expect("three-way handshake accepted");
    assert!(server.conn.lock().retx_q.is_empty(),
        "accepted socket must start with an empty retransmit queue");
    // The `wait_diff` `tcp_recv_sarestart` shape: the accepting side writes a
    // 5-byte payload through the default (Nagle-on) path.
    assert_eq!(stack.tcp_send(&server, b"hello", 65_536, false, false), Ok(5));
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    assert_eq!(stack.tcp_recv(&client, 64), b"hello");
}


fn ki1965_pair(port: u16) -> (NetStack, NetIfaceId, alloc::sync::Arc<crate::loopback::LoopbackDev>, alloc::sync::Arc<crate::stack::TcpEntry>, alloc::sync::Arc<crate::stack::TcpEntry>) {
    let stack = NetStack::new();
    let (iface, lo_dev) = stack.register_loopback();
    let listener = stack.tcp_listen(lo(), port, true).unwrap();
    let client = stack.tcp_connect(lo(), 50_000 + port, lo(), port).unwrap();
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    let server = stack.tcp_accept(&listener).expect("accepted");
    (stack, iface, lo_dev, client, server)
}

/// A send-side shutdown queues its FIN behind data the connection accepted
/// but has not transmitted (a Nagle-held tail): the peer reads every byte,
/// then end of stream.
#[test]
fn ki1965_shutdown_fin_follows_unsent_tail() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let (stack, iface, lo_dev, client, server) = ki1965_pair(95);
    let data: Vec<u8> = (0..384u32).map(|i| i as u8).collect();
    for unit in data.chunks(128) { assert_eq!(stack.tcp_send(&client, unit, 65_536, false, false), Ok(128)); }
    assert!(!client.conn.lock().send_buf.is_empty(), "the tail is held while the first write is unacknowledged");
    assert_eq!(stack.tcp_shutdown(&client, true), Ok(false));
    let mut got = Vec::new();
    for _ in 0..16 {
        stack.drain_loopback(iface, &lo_dev);
        got.extend_from_slice(&stack.tcp_recv(&server, 64));
    }
    assert_eq!(got, data, "every byte written before the shutdown arrives");
    assert!(client.conn.lock().send_buf.is_empty(), "the tail and the FIN were transmitted");
}

/// KI-1965 shape: the client writes 128-byte units, part of them before the
/// server accepts, and the server reads 64-byte units; every byte arrives
/// once, in order.
#[test]
fn ki1965_stream_written_before_accept_arrives_whole() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let stack = NetStack::new();
    let (iface, lo_dev) = stack.register_loopback();
    let listener = stack.tcp_listen(lo(), 94, true).unwrap();
    let client = stack.tcp_connect(lo(), 50_094, lo(), 94).unwrap();
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    const TOTAL: usize = 32 * 1024;
    let data: Vec<u8> = (0..TOTAL).map(|i| (i / 2048) as u8 + b'A').collect();
    let mut sent = 0;
    // Before accept: 24 sends land in the child's receive queue.
    for _ in 0..24 {
        sent += stack.tcp_send(&client, &data[sent..sent + 128], 65_536, false, false).unwrap();
        stack.drain_loopback(iface, &lo_dev);
    }
    let server = stack.tcp_accept(&listener).expect("accepted");
    let mut got = Vec::new();
    while got.len() < TOTAL {
        if sent < TOTAL {
            if let Ok(n) = stack.tcp_send(&client, &data[sent..(sent + 128).min(TOTAL)], 65_536, false, false) { sent += n; }
        }
        for _ in 0..2 { stack.drain_loopback(iface, &lo_dev); }
        let chunk = stack.tcp_recv(&server, 64);
        if chunk.is_empty() && sent == TOTAL { for _ in 0..4 { stack.drain_loopback(iface, &lo_dev); } if stack.tcp_recv(&server, 0).is_empty() && got.len() < TOTAL && stack.tcp_recv(&server, 64).is_empty() { break; } }
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got.len(), TOTAL, "stream length");
    assert!(got == data, "stream content");
}

/// Passive close with an untransmitted tail: LAST-ACK holds the connection
/// until the FIN behind the tail is acknowledged, not at the first data ACK.
#[test]
fn ki1965_passive_close_delivers_tail_before_closing() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let (stack, iface, lo_dev, client, server) = ki1965_pair(96);
    assert_eq!(stack.tcp_shutdown(&client, true), Ok(false));
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    assert_eq!(server.conn.lock().state, crate::tcp_state::TcpState::CloseWait);
    let data: Vec<u8> = (0..384u32).map(|i| (i * 7) as u8).collect();
    for unit in data.chunks(128) { assert_eq!(stack.tcp_send(&server, unit, 65_536, false, false), Ok(128)); }
    assert!(!server.conn.lock().send_buf.is_empty());
    // A one-unit window: the close sends one segment and the rest of the tail
    // and the FIN follow the peer's ACKs.
    server.conn.lock().snd_wnd = 128;
    stack.tcp_close(&server).unwrap();
    assert!(!server.conn.lock().send_buf.is_empty(), "the window holds the tail");
    let mut got = Vec::new();
    for _ in 0..16 {
        stack.drain_loopback(iface, &lo_dev);
        let c = server.conn.lock();
        if c.fin_queued || c.snd_una != c.snd_nxt { assert_eq!(c.state, crate::tcp_state::TcpState::LastAck, "a data ACK does not close LAST-ACK"); }
        drop(c);
        got.extend_from_slice(&stack.tcp_recv(&client, 64));
    }
    assert_eq!(got, data);
    assert_eq!(server.conn.lock().state, crate::tcp_state::TcpState::Closed, "the FIN's ACK closes LAST-ACK");
}

/// CLOSE-WAIT still processes acknowledgements: after the peer's FIN the
/// connection keeps sending (the do_test echo), so its in-flight data must
/// be acknowledged or the send buffer fills and the sender stalls for good.
#[test]
fn ki1965_close_wait_acknowledgements_keep_the_echo_flowing() {
    let _domain = crate::hosted_fixture::init_net_domain();
    let (stack, iface, lo_dev, client, server) = ki1965_pair(97);
    assert_eq!(stack.tcp_shutdown(&client, true), Ok(false));
    for _ in 0..3 { stack.drain_loopback(iface, &lo_dev); }
    assert_eq!(server.conn.lock().state, crate::tcp_state::TcpState::CloseWait);
    const TOTAL: usize = 4 * 65_536;
    let data: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
    let (mut sent, mut got, mut idle) = (0usize, Vec::new(), 0);
    while got.len() < TOTAL && idle < 64 {
        let before = (sent, got.len());
        if sent < TOTAL {
            if let Ok(n) = stack.tcp_send(&server, &data[sent..(sent + 128).min(TOTAL)], 65_536, true, false) { sent += n; }
        }
        stack.drain_loopback(iface, &lo_dev);
        let _ = stack.tcp_recv_with(&client, 4096, false, |bytes| { got.extend_from_slice(bytes); Ok::<_, ()>(((), bytes.len())) });
        stack.drain_loopback(iface, &lo_dev);
        idle = if (sent, got.len()) == before { idle + 1 } else { 0 };
    }
    assert_eq!(got.len(), TOTAL, "the CLOSE-WAIT sender stalled with {} of {} sent", sent, TOTAL);
    assert!(got == data);
}
