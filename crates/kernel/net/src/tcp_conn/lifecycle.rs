//! Lifecycle and control-plane helpers for `TcpConn`.

use alloc::vec::Vec;

use crate::tcp_conn::{TcpConn, TcpConnError};
use crate::tcp_state::{TcpEvent, TcpState};
use crate::tcp_conn::types::{TcpCongestionControl, TcpTelemetry, OWN_MSS_DEFAULT, RCV_MSS_DEFAULT, RCV_MSS_MIN};
use crate::tcp_hdr::flags;

/// Link MTU the close-time push sizes segments for, as every output caller does.
const FIN_PUSH_MTU: usize = 1500;

impl TcpConn {
    /// Build a brand-new client TCB. State starts CLOSED; caller
    /// then calls `active_open` to emit the initial SYN.
    /// # C: O(1)
    pub fn new_client(local: crate::tcp_conn::Endpoint, remote: crate::tcp_conn::Endpoint, isn: u32) -> Self {
        Self {
            local,
            remote,
            state: TcpState::Closed,
            snd_una: isn,
            snd_nxt: isn,
            rcv_nxt: 0,
            rcv_read_seq: 0,
            window: 65535,
            send_buf: alloc::collections::VecDeque::new(),
            fin_queued: false,
            recv_buf: crate::tcp_conn::types::RecvBuf::default(),
            urgent: None,
            oob_consumed: None,
            retx_q:   alloc::collections::VecDeque::new(),
            srtt_ns:  0,
            rttvar_ns: 0,
            rto_ns:   1_000_000_000,
            tw_start_ns: 0,
            peer_mss: 0,
            rcv_mss: 0,
            snd_wscale: 0,
            rcv_wscale: 0,
            snd_wnd: 65535,
            segs_in: 0,
            bytes_received: 0,
            rcv_ooopack: 0,
            bytes_acked: 0,
            segs_out: 0,
            data_segs_out: 0,
            bytes_sent: 0,
            bytes_retrans: 0,
            telemetry: alloc::boxed::Box::new(TcpTelemetry::default()),
            ooo_buf: alloc::collections::BTreeMap::new(),
            ts_enabled: false,
            ts_recent:  0,
            ts_off:     0,
            own_mss:    0,
            path_mtu:   0,
            congestion: TcpCongestionControl::Cubic,
            cc_locked:  false,
            cwnd:       10 * (OWN_MSS_DEFAULT as u32),
            cwnd_clamp: u32::MAX,
            ssthresh:   u32::MAX,
            dup_acks:   0,
            reordering: 3,
            rto_min_ns: 200_000_000,
            rto_min_locked: false,
            window_clamp: u32::MAX,
            route_features: 0,
            quickack: true,
            fastopen_no_cookie: false,
            fastopen_opt: None,
            syncookie_isn: 0,
            syncookie_mss: 0,
            syn_fastopen: false, syn_fastopen_exp: false,
            syn_data: false, syn_data_acked: false,
            fastopen_confirming: false, fastopen_learned: None, data_segs_in: 0,
            fastopen_client_fail: crate::tcp_fastopen::TFO_STATUS_NONE,
            fastopen_blackhole_seen: false,
            fastopen_child: false,
            rcv_buf_cap: 65_536,
            rcv_buf_max: 4 * 1024 * 1024,
            rcv_buf_locked: false,
            rcv_peak:    0,
            rcv_ssthresh: 65_536,
            rcv_rtt_ns: 0,
            rcv_rtt_stamp_ns: 0,
            rcv_rtt_seq: 0,
            rcv_space: 0,
            rcv_space_stamp_ns: 0,
            rcv_space_read_seq: 0,
            cubic_w_max:    0,
            cubic_epoch_ms: 0,
            cubic_k_ms:     0,
            ecn_enabled: false,
            send_ece:    false,
            send_cwr:    false,
            ecn_last_reduce_ms: 0,
            ka_enabled:  false,
            ka_idle_ns:  7_200_000_000_000,
            ka_intvl_ns:    75_000_000_000,
            ka_cnt_max:  9,
            ka_count:    0,
            last_rx_ns:  0,
            last_data_sent_ns: 0,
            last_data_recv_ns: 0,
            last_ack_recv_ns: 0,
            next_ka_ns:  0,
            syn_retries: crate::tcp_conn::SYN_RETRIES_DEFAULT,
            linger2_ns:  crate::tcp_conn::LINGER2_DEFAULT_NS,
            thin_lto:    false,
            user_timeout_ns: 0,
            first_unacked_ns: 0,
            repair:      false,
            mss_clamp:   0,
            sack_ok:     false,
            wscale_ok:   false,
            notsent_lowat: u32::MAX,
            tx_delay_ns: 0,
            rto_max_ns:  crate::tcp_conn::RTO_MAX_DEFAULT_NS,
            delack_max_ns: crate::tcp_conn::DELACK_MAX_DEFAULT_NS,
            delack_ato_ns: 0,
            snd_wl1:     0,
            max_window:  0,
            rcv_wnd:     0,
            rcv_wup:     0,
            ack_pending: false,
            ack_deadline_ns: 0,
            syn_bytes: None,
            rcv_iif: 0, rcv_ttl: 0, rcv_tos: 0,
            rsk: crate::tcp_conn::reqsk::ReqSock::default(),
            orphan: false, rcv_shutdown: false, last_oow_ack_ms: 0,
        }
    }

    /// Build a brand-new listener TCB. State starts LISTEN.
    /// # C: O(1)
    pub fn new_listener(local: crate::tcp_conn::Endpoint) -> Self {
        Self {
            local,
            remote: crate::tcp_conn::Endpoint { ip: crate::addr::IpAddr::V4(crate::addr::Ipv4Addr::ANY), port: 0 },
            state: TcpState::Listen,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            rcv_read_seq: 0,
            window: 65535,
            send_buf: alloc::collections::VecDeque::new(),
            fin_queued: false,
            recv_buf: crate::tcp_conn::types::RecvBuf::default(),
            urgent: None,
            oob_consumed: None,
            retx_q:   alloc::collections::VecDeque::new(),
            srtt_ns:  0,
            rttvar_ns: 0,
            rto_ns:   1_000_000_000,
            tw_start_ns: 0,
            peer_mss: 0,
            rcv_mss: 0,
            snd_wscale: 0,
            rcv_wscale: 0,
            snd_wnd: 65535,
            segs_in: 0,
            bytes_received: 0,
            rcv_ooopack: 0,
            bytes_acked: 0,
            segs_out: 0,
            data_segs_out: 0,
            bytes_sent: 0,
            bytes_retrans: 0,
            telemetry: alloc::boxed::Box::new(TcpTelemetry::default()),
            ooo_buf: alloc::collections::BTreeMap::new(),
            ts_enabled: false,
            ts_recent:  0,
            ts_off:     0,
            own_mss:    0,
            path_mtu:   0,
            congestion: TcpCongestionControl::Cubic,
            cc_locked:  false,
            cwnd:       10 * (OWN_MSS_DEFAULT as u32),
            cwnd_clamp: u32::MAX,
            ssthresh:   u32::MAX,
            dup_acks:   0,
            reordering: 3,
            rto_min_ns: 200_000_000,
            rto_min_locked: false,
            window_clamp: u32::MAX,
            route_features: 0,
            quickack: true,
            fastopen_no_cookie: false,
            fastopen_opt: None,
            syncookie_isn: 0,
            syncookie_mss: 0,
            syn_fastopen: false, syn_fastopen_exp: false,
            syn_data: false, syn_data_acked: false,
            fastopen_confirming: false, fastopen_learned: None, data_segs_in: 0,
            fastopen_client_fail: crate::tcp_fastopen::TFO_STATUS_NONE,
            fastopen_blackhole_seen: false,
            fastopen_child: false,
            rcv_buf_cap: 65_536,
            rcv_buf_max: 4 * 1024 * 1024,
            rcv_buf_locked: false,
            rcv_peak:    0,
            rcv_ssthresh: 65_536,
            rcv_rtt_ns: 0,
            rcv_rtt_stamp_ns: 0,
            rcv_rtt_seq: 0,
            rcv_space: 0,
            rcv_space_stamp_ns: 0,
            rcv_space_read_seq: 0,
            cubic_w_max:    0,
            cubic_epoch_ms: 0,
            cubic_k_ms:     0,
            ecn_enabled: false,
            send_ece:    false,
            send_cwr:    false,
            ecn_last_reduce_ms: 0,
            ka_enabled:  false,
            ka_idle_ns:  7_200_000_000_000,
            ka_intvl_ns:    75_000_000_000,
            ka_cnt_max:  9,
            ka_count:    0,
            last_rx_ns:  0,
            last_data_sent_ns: 0,
            last_data_recv_ns: 0,
            last_ack_recv_ns: 0,
            next_ka_ns:  0,
            syn_retries: crate::tcp_conn::SYN_RETRIES_DEFAULT,
            linger2_ns:  crate::tcp_conn::LINGER2_DEFAULT_NS,
            thin_lto:    false,
            user_timeout_ns: 0,
            first_unacked_ns: 0,
            repair:      false,
            mss_clamp:   0,
            sack_ok:     false,
            wscale_ok:   false,
            notsent_lowat: u32::MAX,
            tx_delay_ns: 0,
            rto_max_ns:  crate::tcp_conn::RTO_MAX_DEFAULT_NS,
            delack_max_ns: crate::tcp_conn::DELACK_MAX_DEFAULT_NS,
            delack_ato_ns: 0,
            snd_wl1:     0,
            max_window:  0,
            rcv_wnd:     0,
            rcv_wup:     0,
            ack_pending: false,
            ack_deadline_ns: 0,
            syn_bytes: None,
            rcv_iif: 0, rcv_ttl: 0, rcv_tos: 0,
            rsk: crate::tcp_conn::reqsk::ReqSock::default(),
            orphan: false, rcv_shutdown: false, last_oow_ack_ms: 0,
        }
    }

    /// Last-descriptor close: the connection becomes an orphan and its
    /// receive side is shut. Unread received data aborts with a reset; an
    /// established connection queues its FIN; one already in FIN-WAIT-2 starts
    /// the orphan hold, or resets when `TCP_LINGER2` is negative. Returns the
    /// segments to transmit. # C: O(send_buf)
    pub fn drop_close(&mut self) -> Vec<Vec<u8>> {
        self.orphan = true;
        self.rcv_shutdown = true;
        match self.state {
            // Closing an unsynchronized active open sends nothing: the peer
            // holds no state for it, and a SYN-ACK still in flight draws the
            // no-socket reset.
            TcpState::SynSent => {
                self.state = TcpState::Closed;
                Vec::new()
            }
            TcpState::SynRecv => {
                let seg = self.build_segment(flags::RST, &[]);
                self.state = TcpState::Closed;
                alloc::vec![seg]
            }
            TcpState::Closed | TcpState::Listen | TcpState::TimeWait => Vec::new(),
            _ if !self.recv_buf.is_empty() => self.abort_close(),
            TcpState::Established | TcpState::CloseWait => self.local_close().unwrap_or_default(),
            TcpState::FinWait2 if self.linger2_ns == 0 => self.abort_close(),
            TcpState::FinWait2 => {
                self.tw_start_ns = crate::tcp_conn::ka_now_ns().max(1);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Close by reset: the connection drops to CLOSED and one RST|ACK goes
    /// out at the next sequence the peer can accept. # C: O(1)
    pub fn abort_close(&mut self) -> Vec<Vec<u8>> {
        let rst = self.build_active_reset();
        self.state = TcpState::Closed;
        self.send_buf.clear();
        self.retx_q.clear();
        self.fin_queued = false;
        alloc::vec![rst]
    }

    /// RST|ACK at `snd_nxt`, or at the window's right edge when `snd_nxt`
    /// lies beyond it, acknowledging `rcv_nxt`. # C: O(1)
    pub fn build_active_reset(&mut self) -> Vec<u8> {
        let wnd_end = self.snd_una.wrapping_add(self.snd_wnd);
        let beyond = self.snd_nxt.wrapping_sub(wnd_end);
        let seq = if beyond == 0 || (beyond & 0x8000_0000) != 0
            || (self.wscale_ok && beyond < (1u32 << self.rcv_wscale)) { self.snd_nxt } else { wnd_end };
        self.build_segment_at(seq, flags::RST | flags::ACK, &[], 0)
    }

    /// `SO_LINGER` with a zero timeout: abort. A reset goes out only from a
    /// state whose peer holds a synchronized connection, or from CLOSING /
    /// LAST-ACK with data still unsent. # C: O(1)
    pub fn linger_abort(&mut self) -> Vec<Vec<u8>> {
        self.orphan = true;
        self.rcv_shutdown = true;
        let need = matches!(self.state, TcpState::Established | TcpState::CloseWait
            | TcpState::FinWait1 | TcpState::FinWait2 | TcpState::SynRecv)
            || (matches!(self.state, TcpState::Closing | TcpState::LastAck)
                && (self.fin_queued || !self.send_buf.is_empty()));
        if need { return self.abort_close(); }
        self.state = TcpState::Closed;
        Vec::new()
    }

    /// Local close: transition out of ESTABLISHED and queue the FIN after
    /// every byte already accepted for sending. With nothing untransmitted the
    /// FIN goes now; otherwise it rides the last data segment, pushed here
    /// without Nagle and later by ACK-driven output. Returns the segments to
    /// transmit now. # C: O(send_buf)
    pub fn local_close(&mut self) -> Result<Vec<Vec<u8>>, TcpConnError> {
        let evt = match self.state {
            TcpState::Established => TcpEvent::LocalClose,
            TcpState::CloseWait   => TcpEvent::LocalClose,
            _ => return Err(TcpConnError::BadState),
        };
        let new_state = crate::tcp_state::transition(self.state, evt).ok_or(TcpConnError::BadState)?;
        if !self.send_buf.is_empty() {
            self.state = new_state;
            self.fin_queued = true;
            self.note_fastopen_ofo_fin_blackhole();
            return Ok(self.output(FIN_PUSH_MTU, true, false));
        }
        // The bare FIN is queued like data, so the retransmit timer re-sends
        // it until it is acknowledged.
        let seq = self.snd_nxt;
        let seg = self.build_segment(flags::FIN | flags::ACK, &[]);
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        self.retx_q.push_back(crate::tcp_conn::UnackedSegment {
            seq, flags: flags::FIN | flags::ACK, payload: Vec::new(), last_sent_ns: 0,
            delivered_at_send: 0, delivered_mstamp_ns: 0, first_sent_ns: 0,
            delivery_app_limited: false, retries: 0, sacked: false,
        });
        self.state = new_state;
        self.note_fastopen_ofo_fin_blackhole();
        Ok(alloc::vec![seg])
    }

    /// Apply Linux TCP send shutdown: cancel an active open without a FIN,
    /// otherwise emit at most one FIN for an established connection. # C: O(1)
    pub fn shutdown_write(&mut self) -> Result<Option<Vec<Vec<u8>>>, TcpConnError> {
        match self.state {
            TcpState::SynSent => {
                self.state = TcpState::Closed;
                self.send_buf.clear();
                self.retx_q.clear();
                Ok(None)
            }
            TcpState::Established | TcpState::CloseWait => self.local_close().map(Some),
            _ => Ok(None),
        }
    }

    /// F193: keepalive scheduler — delegate to tcp_cc. # C: O(1)
    pub fn keepalive_due(&mut self, now_ns: u64) -> Option<Vec<u8>> {
        crate::tcp_cc::keepalive_due(self, now_ns)
    }

    /// F193: build a 0-byte probe at seq=snd_una-1. # C: O(1)
    pub(crate) fn build_keepalive_probe(&mut self) -> Vec<u8> {
        self.build_keepalive_probe_with_flag(flags::ACK)
    }

    /// F194: 0-byte segment at seq=snd_una-1 with caller flags.
    /// Used by SO_LINGER abortive close to emit RST. # C: O(1)
    pub fn build_keepalive_probe_with_flag(&mut self, flag_bits: u8) -> Vec<u8> {
        let saved = self.snd_nxt;
        self.snd_nxt = self.snd_una.wrapping_sub(1);
        let seg = self.build_segment(flag_bits, &[]);
        self.snd_nxt = saved;
        seg
    }

    /// F185+F187: CC API delegates to tcp_cc module. # C: O(1)
    pub fn cc_on_ack(&mut self, acked: u32, payload_len: u32) {
        crate::tcp_cc::on_ack(self, acked, payload_len)
    }

    /// F187: RTO loss event. # C: O(1)
    pub fn cc_on_rto(&mut self) {
        crate::tcp_cc::on_rto(self)
    }

    /// F187: test hook for cubic integer-cuberoot helper. # C: O(log x)
    #[cfg(test)]
    pub fn icbrt_test(x: u64) -> u64 {
        crate::tcp_cc::icbrt(x)
    }

    /// F186: advertised window = free recv-buf bytes, shifted right by snd_wscale.
    /// # C: O(1)
    pub fn current_rcv_window(&self) -> u16 {
        let free = (self.rcv_buf_cap as usize).saturating_sub(self.recv_buf.len) as u32;
        let scaled = core::cmp::min(core::cmp::min(free, self.window_clamp), self.rcv_ssthresh)
            >> self.snd_wscale;
        if scaled > u16::MAX as u32 { u16::MAX } else { scaled as u16 }
    }

    /// Actual receive-window bytes currently advertised on the wire. # C: O(1)
    pub fn advertised_rcv_wnd(&self) -> u32 {
        (self.current_rcv_window() as u32) << self.snd_wscale
    }

    /// Receiver MSS used by delayed-ACK decisions and TCP_INFO. # C: O(1)
    pub fn rcv_mss(&self) -> u16 {
        let own = if self.own_mss == 0 { crate::tcp_conn::OWN_MSS_DEFAULT } else { self.own_mss };
        if self.rcv_mss != 0 { return self.rcv_mss.min(own); }
        let window = (self.advertised_rcv_wnd() / 2).min(u32::from(u16::MAX)) as u16;
        own.min(RCV_MSS_DEFAULT).min(window).max(RCV_MSS_MIN)
    }

    /// Record one validated payload segment for receiver-MSS adaptation. # C: O(1)
    pub(crate) fn note_rcv_mss(&mut self, payload_len: usize) {
        let observed = payload_len.min(usize::from(u16::MAX)) as u16;
        if observed < self.rcv_mss() { return; }
        let own = if self.own_mss == 0 { crate::tcp_conn::OWN_MSS_DEFAULT } else { self.own_mss };
        self.rcv_mss = observed.min(own);
    }

    /// Apply `setsockopt(SO_RCVBUF)` to the advertised receive window and stop
    /// autotuning (Linux `__sock_set_rcvbuf`: sets `SOCK_RCVBUF_LOCK`, and
    /// `sk_rcvbuf` is what `__tcp_select_window` then works from). `bytes` is
    /// the already-doubled, already-floored value the socket layer stored.
    /// # C: O(1)
    pub fn set_rcv_buf_cap(&mut self, bytes: u32) {
        self.rcv_buf_cap = bytes;
        self.rcv_buf_max = bytes;
        self.rcv_peak = 0;
        self.rcv_ssthresh = bytes.min(self.window_clamp);
        self.rcv_buf_locked = true;
    }

    /// F186: grow advertised receive window when observed peak exceeds half cap.
    /// # C: O(1)
    pub fn rcv_autotune(&mut self) {
        // `tcp_rcv_space_adjust` is a no-op once the application locked the
        // buffer with `setsockopt(SO_RCVBUF)`.
        if self.rcv_buf_locked { return; }
        let len = self.recv_buf.len as u32;
        if len > self.rcv_peak {
            self.rcv_peak = len;
        }
        if self.rcv_peak > self.rcv_buf_cap / 2 && self.rcv_buf_cap < self.rcv_buf_max {
            self.rcv_buf_cap = core::cmp::min(self.rcv_buf_cap.saturating_mul(2), self.rcv_buf_max);
            self.rcv_ssthresh = self.rcv_buf_cap.min(self.window_clamp);
            self.rcv_peak = 0;
        }
    }
}
