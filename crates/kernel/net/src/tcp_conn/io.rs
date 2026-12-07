//! Segment input and the core state transitions it drives.
//!
//! Module manifest:
//! - stream.rs : the socket-facing side — queued sends turned into segments,
//!               and the receive buffer handed to readers.
//! - close.rs  : reset admission, the close-side state moves and TIME-WAIT.
//! - text.rs   : in-order/out-of-order segment text and acknowledgement apply.

use alloc::vec::Vec;

use crate::tcp_conn::{TcpConn, TcpConnError};
use crate::tcp_state::{TcpEvent, TcpState};
use crate::tcp_hdr::flags;

mod stream;
mod close;
mod text;
pub use close::{reset_errno, RstVerdict, ORPHAN_RETRIES, TIME_WAIT_NS};

/// A congestion echo counts only on a non-SYN acknowledgement: the echo bit on
/// a SYN or SYN-ACK carries the capability negotiation, not a congestion
/// report. # C: O(1)
fn ecn_echo_ack(hdr: &crate::tcp_hdr::TcpHdr) -> bool {
    (hdr.flags & flags::ECE) != 0 && (hdr.flags & flags::SYN) == 0
}

impl TcpConn {
    fn append_recv_payload(&mut self, seq: u32, payload: &[u8], timestamp_ns: u64) {
        let mut start = 0usize;
        for index in 0..payload.len() {
            if self.oob_consumed != Some(seq.wrapping_add(index as u32)) { continue; }
            if start != index { self.recv_buf.push_payload(&payload[start..index], timestamp_ns); }
            self.oob_consumed = None;
            start = index + 1;
        }
        if start != payload.len() { self.recv_buf.push_payload(&payload[start..], timestamp_ns); }
    }

    /// Accept payload into the contiguous receive stream. # C: O(payload)
    fn receive_payload(&mut self, seq: u32, payload: &[u8], timestamp_ns: u64) {
        self.append_recv_payload(seq, payload, timestamp_ns);
        self.bytes_received = self.bytes_received.saturating_add(payload.len() as u64);
    }

    /// Advance the cumulative ACK and retain Linux's monotonic byte total. # C: O(1)
    pub(crate) fn advance_snd_una(&mut self, ack: u32) {
        let delta = ack.wrapping_sub(self.snd_una);
        if delta != 0 && (delta & 0x8000_0000) == 0 {
            self.bytes_acked = self.bytes_acked.saturating_add(delta as u64);
            self.snd_una = ack;
        }
    }

    pub(crate) fn trim_retx_acked(&mut self, ack: u32) {
        while let Some(front) = self.retx_q.front_mut() {
            let len = front.payload.len() as u32 +
                if (front.flags & (flags::SYN | flags::FIN)) != 0 { 1 } else { 0 };
            let acked = ack.wrapping_sub(front.seq);
            if acked == 0 || (acked & 0x8000_0000) != 0 { break; }
            if acked >= len {
                self.retx_q.pop_front();
                continue;
            }
            let mut payload_acked = acked;
            if (front.flags & flags::SYN) != 0 {
                front.flags &= !flags::SYN;
                payload_acked -= 1;
            }
            front.seq = ack;
            let trim = core::cmp::min(payload_acked as usize, front.payload.len());
            front.payload.drain(..trim);
            break;
        }
    }

    /// Client active open: emit a SYN with MSS + WindowScale,
    /// transition to SynSent.
    pub fn active_open(&mut self) -> Result<Vec<u8>, TcpConnError> {
        let new_state = crate::tcp_state::transition(self.state, TcpEvent::ActiveOpen)
            .ok_or(TcpConnError::BadState)?;
        let seq_start = self.snd_nxt;
        self.snd_wscale = crate::tcp_conn::OWN_WSCALE;
        let seg = self.build_syn_with_opts(flags::SYN | flags::ECE | flags::CWR);
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        self.state = new_state;
        self.retx_q.push_back(crate::tcp_conn::UnackedSegment {
            seq: seq_start,
            flags: flags::SYN,
            payload: Vec::new(),
            last_sent_ns: 0,
            delivered_at_send: 0, delivered_mstamp_ns: 0, first_sent_ns: 0, delivery_app_limited: false,
            retries: 0,
            sacked: false,
        });
        Ok(seg)
    }

    /// Apply a received segment and optionally emit a response segment.
    pub fn input(&mut self, src_ip: crate::addr::IpAddr, dst_ip: crate::addr::IpAddr, seg: &[u8])
        -> Result<Option<Vec<u8>>, TcpConnError>
    {
        let hdr = crate::tcp_hdr::parse_ip(seg, src_ip, dst_ip)
            .map_err(|_| TcpConnError::BadHdr)?;
        self.input_completing_request(src_ip, dst_ip, seg, hdr,
            vfs::inode_times::realtime_now_ns(), crate::syncookies::Permitted::ALL)
    }

    /// Apply a filter-trimmed segment whose original checksum passed. # C: O(payload)
    pub fn input_prevalidated(&mut self, src_ip: crate::addr::IpAddr,
                              dst_ip: crate::addr::IpAddr, seg: &[u8])
        -> Result<Option<Vec<u8>>, TcpConnError>
    {
        self.input_prevalidated_at(src_ip, dst_ip, seg, vfs::inode_times::realtime_now_ns())
    }

    /// Apply a checksummed segment with its ingress realtime timestamp. # C: O(payload)
    pub fn input_prevalidated_at(&mut self, src_ip: crate::addr::IpAddr,
        dst_ip: crate::addr::IpAddr, seg: &[u8], timestamp_ns: u64)
        -> Result<Option<Vec<u8>>, TcpConnError>
    {
        let hdr = crate::tcp_hdr::parse_prevalidated(seg).map_err(|_| TcpConnError::BadHdr)?;
        self.input_completing_request(src_ip, dst_ip, seg, hdr, timestamp_ns,
            crate::syncookies::Permitted::ALL)
    }

    /// The segment that turns a request into a connection is applied twice:
    /// once to complete the handshake, and once against the connection that
    /// now exists, which is the only state that consumes payload. A client
    /// that sends its request on the acknowledgement — and every client of a
    /// listener holding `TCP_DEFER_ACCEPT`, whose bare acknowledgements were
    /// dropped — would otherwise have those bytes discarded with the
    /// handshake. Iterative rather than recursive: the second pass runs in
    /// ESTABLISHED and cannot complete a request again.
    /// # C: O(payload)
    pub(super) fn input_completing_request(&mut self, src_ip: crate::addr::IpAddr,
                                dst_ip: crate::addr::IpAddr, seg: &[u8], hdr: crate::tcp_hdr::TcpHdr,
                                timestamp_ns: u64, permitted: crate::syncookies::Permitted)
        -> Result<Option<Vec<u8>>, TcpConnError>
    {
        self.segs_in = self.segs_in.saturating_add(1);
        let was_request = self.state == TcpState::SynRecv;
        let resp = self.input_with_header(src_ip, dst_ip, seg, hdr, timestamp_ns, permitted)?;
        if !was_request || self.state != TcpState::Established { return Ok(resp); }
        let carries = seg.len() > hdr.payload_offset() || (hdr.flags & flags::FIN) != 0;
        if !carries { return Ok(resp); }
        self.input_with_header(src_ip, dst_ip, seg, hdr, timestamp_ns, permitted)
    }

    fn input_with_header(&mut self, src_ip: crate::addr::IpAddr,
                         dst_ip: crate::addr::IpAddr, seg: &[u8], hdr: crate::tcp_hdr::TcpHdr,
                         timestamp_ns: u64, permitted: crate::syncookies::Permitted)
        -> Result<Option<Vec<u8>>, TcpConnError>
    {
        self.note_info_receive_at(crate::tcp_conn::ka_now_ns(), hdr.flags,
            seg.len().saturating_sub(hdr.payload_offset()));
        self.ka_count = 0;
        if (hdr.flags & flags::RST) != 0 {
            return self.rst_input(&hdr, crate::tcp_conn::ka_now_ns());
        }
        match self.state {
            TcpState::Listen if (hdr.flags & flags::SYN) != 0 => {
                self.remote = crate::tcp_conn::Endpoint { ip: src_ip, port: hdr.src_port };
                self.rcv_nxt = hdr.seq.wrapping_add(1);
                self.rcv_read_seq = self.rcv_nxt;
                // Linux `tcp_v4_init_seq_and_ts_off` keys the passive ISN on the
                // packet's own (daddr, saddr, dest, source) — the wildcard
                // listener's `self.local.ip` may be ANY, so use the delivered
                // destination. This opened at 0 before:
                // every inbound connection to any listening service started at
                // sequence 0, so blind injection needed no guess at all.
                let isn = crate::secure_seq::secure_tcp_seq(
                    dst_ip, src_ip, self.local.port, hdr.src_port);
                self.snd_una = isn;
                self.snd_nxt = isn;
                self.ts_off = crate::secure_seq::secure_tcp_ts_off(
                    dst_ip, src_ip, self.local.port, hdr.src_port);
                if let Some(m) = crate::tcp_hdr::parse_mss_option(seg) { self.peer_mss = m; }
                if let (true, Some(s)) = (permitted.window_scaling,
                    crate::tcp_hdr::parse_wscale_option(seg)) {
                    self.wscale_ok = true;
                    self.rcv_wscale = s;
                    self.snd_wscale = crate::tcp_conn::OWN_WSCALE;
                }
                if let (true, Some((tsval, _))) = (permitted.timestamps,
                    crate::tcp_hdr::parse_ts_option(seg)) {
                    self.ts_enabled = true;
                    self.ts_recent  = tsval;
                }
                // Selective acknowledgement is only usable when the peer said
                // so on its SYN; sending blocks to a peer that never permitted
                // them is an option it is entitled to reject the segment over.
                self.sack_ok = permitted.sack && crate::tcp_hdr::parse_sack_permitted(seg);
                self.snd_wnd = hdr.window as u32;
                self.state = crate::tcp_state::transition(self.state, TcpEvent::RecvSyn)
                    .ok_or(TcpConnError::BadState)?;
                let mut sa_flags = flags::SYN | flags::ACK;
                if (hdr.flags & (flags::ECE | flags::CWR)) == (flags::ECE | flags::CWR) {
                    self.ecn_enabled = true;
                    sa_flags |= flags::ECE;
                }
                // A cookie handshake keeps no request, so the sequence number
                // this side sends has to BE the request: the keyed ISN above
                // is replaced by the cookie the listener minted, and the MSS
                // the connection believes the peer announced is the one the
                // cookie can actually carry back. Everything else the SYN
                // taught is negotiated into the SYN-ACK's timestamp instead
                // (`syn_options`).
                if let Some(cookie) = self.syncookie() {
                    self.snd_una = cookie.isn;
                    self.snd_nxt = cookie.isn;
                    self.peer_mss = cookie.mss;
                }
                // A SYN whose data was accepted delivers that data now, before
                // the SYN-ACK is built: the acknowledgement it carries has to
                // cover the payload, or the peer retransmits what this side
                // has already handed to the program.
                if self.fastopen_child && seg.len() > hdr.payload_offset() {
                    let payload = &seg[hdr.payload_offset()..];
                    self.note_rcv_mss(payload.len());
                    self.data_segs_in = self.data_segs_in.saturating_add(1);
                    self.receive_payload(self.rcv_nxt, payload, timestamp_ns);
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                    self.note_rcv_rtt_at(crate::tcp_conn::ka_now_ns());
                    if (hdr.flags & flags::FIN) != 0 {
                        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                        self.state = crate::tcp_state::transition(self.state, TcpEvent::RecvFin)
                            .ok_or(TcpConnError::BadState)?;
                    }
                }
                let resp = self.build_syn_with_opts(sa_flags);
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.retx_q.push_back(crate::tcp_conn::UnackedSegment {
                    seq: self.snd_nxt.wrapping_sub(1),
                    flags: sa_flags,
                    payload: Vec::new(),
                    last_sent_ns: 0,
                    delivered_at_send: 0, delivered_mstamp_ns: 0, first_sent_ns: 0, delivery_app_limited: false,
                    retries: 0,
                    sacked: false,
                });
                // The connection is now a request: its own timer owns the
                // SYN-ACK retransmits and the deferring period, not the data
                // retransmit path.
                self.rsk = crate::tcp_conn::reqsk::ReqSock::default();
                self.rsk.arm(crate::tcp_conn::ka_now_ns(), self.rto_max_ns);
                Ok(Some(resp))
            }
            TcpState::SynSent if (hdr.flags & (flags::SYN | flags::ACK)) == (flags::SYN | flags::ACK) => {
                // Read before the retransmit queue is trimmed: what the
                // answer teaches depends on how many times the SYN went out
                // and on whether the data it carried is still owed.
                self.learn_from_synack(seg, hdr.ack, self.snd_una);
                self.rcv_nxt = hdr.seq.wrapping_add(1);
                self.rcv_read_seq = self.rcv_nxt;
                self.advance_snd_una(hdr.ack);
                self.note_delivery_acked_at(hdr.ack, crate::tcp_conn::ka_now_ns(), ecn_echo_ack(&hdr));
                if let Some(m) = crate::tcp_hdr::parse_mss_option(seg) { self.peer_mss = m; }
                match permitted.window_scaling
                    .then(|| crate::tcp_hdr::parse_wscale_option(seg)).flatten()
                {
                    Some(s) => { self.wscale_ok = true; self.rcv_wscale = s; }
                    // The peer declined scaling. This side offered it on the
                    // SYN and set its own scale in advance, so that has to be
                    // taken back: continuing to shift the advertised window
                    // would report a window the peer reads unshifted.
                    None => { self.rcv_wscale = 0; self.snd_wscale = 0; }
                }
                self.sack_ok = permitted.sack && crate::tcp_hdr::parse_sack_permitted(seg);
                if let Some((tsval, _)) = permitted.timestamps
                    .then(|| crate::tcp_hdr::parse_ts_option(seg)).flatten()
                {
                    self.ts_enabled = true;
                    self.ts_recent  = tsval;
                }
                self.snd_wnd = hdr.window as u32;
                if (hdr.flags & flags::ECE) != 0 && (hdr.flags & flags::CWR) == 0 {
                    self.ecn_enabled = true;
                }
                self.trim_retx_acked(hdr.ack);
                self.refresh_chrono_at(crate::tcp_conn::ka_now_ns());
                self.state = crate::tcp_state::transition(self.state, TcpEvent::RecvSynAck)
                    .ok_or(TcpConnError::BadState)?;
                let resp = self.build_segment(flags::ACK, &[]);
                Ok(Some(resp))
            }
            TcpState::SynRecv if (hdr.flags & flags::SYN) != 0 => {
                // A lost SYN-ACK causes the peer to retransmit its SYN. Keep
                // the half-open child and retransmit the exact SYN-ACK from
                // its retained sequence number; creating a second child
                // would consume another backlog slot and violate tuple
                // identity.
                let Some(synack) = self.retx_q.front().map(|segment| self.build_retx(segment))
                    else { return Ok(None); };
                Ok(Some(synack))
            }
            TcpState::SynRecv if (hdr.flags & flags::ACK) != 0 => {
                // An acknowledgement is checked for acceptability BEFORE the
                // state arm runs: older than what is already acknowledged, or
                // naming a sequence never sent, and a connection that has not
                // finished its handshake answers with one reset and no
                // challenge acknowledgement. Without this a segment that
                // guessed the 4-tuple establishes a connection it never
                // acknowledged (B2050).
                if !crate::tcp_conn::synrecv::socket_ack_acceptable(
                    hdr.ack, self.snd_una, self.snd_nxt)
                {
                    let payload_len = seg.len().saturating_sub(hdr.payload_offset());
                    let end = crate::tcp_conn::synrecv::end_seq(hdr.seq, payload_len, hdr.flags);
                    return Ok(Some(self.build_rst_reply(hdr.flags, hdr.ack, end)));
                }
                // Linux `tcp_rcv_state_process`
                // runs `tcp_ack` — and therefore `tcp_clean_rtx_queue` — BEFORE
                // the `case TCP_SYN_RECV:` arm, then that arm installs
                // `tp->snd_una` and
                // `tp->snd_wnd = ntohs(th->window) << tp->rx_opt.snd_wscale`.
                // Without the trim the SYN-ACK stays unacked for the life of the
                // connection, so `output`'s Nagle guard holds every sub-MSS write
                // and `tcp_retx_tick` re-sends a segment the peer already ACKed
                // (B1454).
                self.advance_snd_una(hdr.ack);
                self.note_delivery_acked_at(hdr.ack, crate::tcp_conn::ka_now_ns(), ecn_echo_ack(&hdr));
                self.trim_retx_acked(hdr.ack);
                self.snd_wnd = (hdr.window as u32) << self.rcv_wscale;
                self.refresh_chrono_at(crate::tcp_conn::ka_now_ns());
                self.state = crate::tcp_state::transition(self.state, TcpEvent::RecvAckEstablish)
                    .ok_or(TcpConnError::BadState)?;
                // The request became a connection; its timer stops here.
                self.rsk = crate::tcp_conn::reqsk::ReqSock::default();
                Ok(None)
            }
            TcpState::TimeWait => self.time_wait_input(&hdr, seg, crate::tcp_conn::ka_now_ns()),
            // Once the peer's FIN is in (CLOSE-WAIT, CLOSING, LAST-ACK) only
            // acknowledgements are taken; data after that FIN is not queued.
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2 | TcpState::CloseWait
            | TcpState::Closing | TcpState::LastAck => {
                if self.ts_enabled {
                    if let Some((tsval, _)) = crate::tcp_hdr::parse_ts_option(seg) {
                        let diff = tsval.wrapping_sub(self.ts_recent);
                        if diff & 0x8000_0000 != 0 {
                            return Ok(None);
                        }
                        if hdr.seq == self.rcv_nxt {
                            self.ts_recent = tsval;
                        }
                    }
                }
                let fin_seen = matches!(self.state,
                    TcpState::CloseWait | TcpState::Closing | TcpState::LastAck);
                let payload = if fin_seen { &[][..] } else { &seg[hdr.payload_offset()..] };
                let now_ns = crate::tcp_conn::ka_now_ns();
                // A receive-shut FIN-WAIT connection (closed, or SHUT_RD)
                // answers new data with a reset instead of queueing it.
                if self.refuses_data_after_close(&hdr, payload.len()) {
                    self.state = TcpState::Closed;
                    return Err(TcpConnError::AbortOnData);
                }
                // A segment lying entirely before the receive window is an old
                // duplicate, and RFC 9293 §3.10.7.4 answers it with an
                // acknowledgement rather than silence: that is how a peer
                // answers a keepalive probe, how it answers the SYN-ACK a
                // listener retransmits to a connection it is still holding at
                // the request stage, and how a retransmitted FIN whose ACK was
                // lost is answered. Its acknowledgement is still applied first.
                if payload.is_empty()
                    && (hdr.seq.wrapping_sub(self.rcv_nxt) & 0x8000_0000) != 0
                {
                    self.snd_wnd = (hdr.window as u32) << self.rcv_wscale;
                    if (hdr.flags & flags::ACK) != 0 { self.apply_ack(&hdr, seg, 0); }
                    if self.fin_ack_transitions(now_ns)? { return Ok(None); }
                    return Ok(Some(self.build_ack_with_sack()));
                }
                self.snd_wnd = (hdr.window as u32) << self.rcv_wscale;
                let urgent = if (hdr.flags & flags::URG) != 0 && hdr.urg_ptr != 0 && !payload.is_empty() {
                    let index = hdr.urg_ptr.saturating_sub(1) as usize;
                    (index < payload.len()).then(|| (hdr.seq.wrapping_add(index as u32), payload[index]))
                } else { None };
                let has_fin = (hdr.flags & flags::FIN) != 0 && !fin_seen;
                let mut received_fin = false;
                if !payload.is_empty() || has_fin {
                    received_fin = self.accept_segment_text(&hdr, payload, urgent, has_fin, timestamp_ns);
                }
                if (hdr.flags & flags::ACK) != 0 {
                    self.apply_ack(&hdr, seg, payload.len() as u32);
                    // CLOSING and LAST-ACK end on the acknowledgement of
                    // this side's FIN; the rest of the segment is consumed.
                    if self.fin_ack_transitions(now_ns)? { return Ok(None); }
                }
                let mut emit_fin_ack = None;
                if received_fin {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    if self.state == TcpState::FinWait2 { self.enter_time_wait(now_ns); }
                    else {
                        self.state = crate::tcp_state::transition(self.state, TcpEvent::RecvFin)
                            .unwrap_or(self.state);
                    }
                    emit_fin_ack = Some(self.build_segment(flags::ACK, &[]));
                }
                if !payload.is_empty() && emit_fin_ack.is_none() {
                    if self.ack_now() {
                        self.rcv_wup = self.rcv_nxt;
                        self.ack_pending = false;
                        self.ack_deadline_ns = 0;
                        return Ok(Some(self.build_ack_with_sack()));
                    }
                    // Ping-pong mode: the acknowledgement waits for either the
                    // reply it can ride on or the delayed-ACK deadline, which
                    // its socket-owned delayed-ACK timer stamps and enforces.
                    self.ack_pending = true;
                    self.ack_deadline_ns = now_ns.saturating_add(self.delack_ato_ns());
                    return Ok(None);
                }
                if emit_fin_ack.is_some() {
                    self.rcv_wup = self.rcv_nxt;
                    self.ack_pending = false;
                    self.ack_deadline_ns = 0;
                }
                Ok(emit_fin_ack)
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
#[path = "synrecv_socket_tests.rs"]
mod synrecv_socket_tests;
