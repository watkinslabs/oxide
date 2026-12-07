//! Close-side input: reset admission (RFC 5961), the acknowledgement-driven
//! moves out of FIN-WAIT-1, CLOSING and LAST-ACK, the orphan FIN-WAIT-2
//! timeout, and the answers a TIME-WAIT connection gives.

use alloc::vec::Vec;

use crate::tcp_conn::{TcpConn, TcpConnError};
use crate::tcp_hdr::{flags, TcpHdr};
use crate::tcp_state::{TcpEvent, TcpState};

/// TIME-WAIT hold (`TCP_TIMEWAIT_LEN`), restarted by every segment it answers.
pub const TIME_WAIT_NS: u64 = 60_000_000_000;
/// Retransmits an orphaned connection makes before it is abandoned
/// (`tcp_orphan_retries` = 0 resolves to this while the timer is alive).
pub const ORPHAN_RETRIES: u32 = 8;
/// `tcp_invalid_ratelimit` default for out-of-window and challenge answers.
const OOW_RATELIMIT_MS: u64 = crate::tcp_conn::reqsk::INVALID_RATELIMIT_DEFAULT_MS;

/// What a received reset does to the connection.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RstVerdict {
    /// Sequence-exact: the connection is reset.
    Reset,
    /// In window but not exact (RFC 5961 §3.2): answer with a challenge ACK.
    Challenge,
    /// Unacceptable: dropped silently.
    Drop,
}

/// Error a reset leaves on the socket, by the state it arrived in; `None`
/// where no owner observes it (TIME-WAIT belongs to no socket). # C: O(1)
pub fn reset_errno(state: TcpState) -> Option<syscall::errno::Errno> {
    use syscall::errno::Errno;
    match state {
        TcpState::SynSent => Some(Errno::Econnrefused),
        TcpState::CloseWait => Some(Errno::Epipe),
        TcpState::Closed | TcpState::TimeWait | TcpState::Listen => None,
        _ => Some(Errno::Econnreset),
    }
}

/// `after(a, b)` in sequence space. # C: O(1)
fn seq_after(a: u32, b: u32) -> bool { (b.wrapping_sub(a) as i32) < 0 }

impl TcpConn {
    fn rst_in_window(&self, seq: u32) -> bool {
        let window = (self.current_rcv_window() as u32) << self.snd_wscale;
        if window == 0 { return seq == self.rcv_nxt; }
        let offset = seq.wrapping_sub(self.rcv_nxt);
        offset < window && (offset & 0x8000_0000) == 0
    }

    /// The peer's FIN consumed `rcv_nxt - 1`, so a reset sent at the
    /// sequence of that FIN is still exact. # C: O(1)
    fn reset_after_fin(&self, seq: u32) -> bool {
        seq == self.rcv_nxt.wrapping_sub(1)
            && matches!(self.state, TcpState::CloseWait | TcpState::LastAck | TcpState::Closing)
    }

    /// Right edge of the highest SACK block this side advertises. # C: O(1)
    fn max_sack_end(&self) -> Option<u32> {
        if !self.sack_ok { return None; }
        self.ooo_buf.iter().next_back().map(|(&seq, segment)|
            seq.wrapping_add(segment.payload.len() as u32))
    }

    /// Classify a received reset. # C: O(1)
    pub fn rst_verdict(&self, hdr: &TcpHdr) -> RstVerdict {
        match self.state {
            TcpState::SynSent => {
                if (hdr.flags & flags::ACK) == 0 { return RstVerdict::Drop; }
                let outstanding = self.snd_nxt.wrapping_sub(self.snd_una);
                let acknowledged = hdr.ack.wrapping_sub(self.snd_una);
                if acknowledged != 0 && acknowledged <= outstanding { RstVerdict::Reset }
                else { RstVerdict::Drop }
            }
            TcpState::Listen | TcpState::Closed => RstVerdict::Drop,
            TcpState::TimeWait =>
                if hdr.seq == self.rcv_nxt { RstVerdict::Reset } else { RstVerdict::Drop },
            _ => {
                if hdr.seq == self.rcv_nxt || self.reset_after_fin(hdr.seq)
                    || self.max_sack_end() == Some(hdr.seq) { return RstVerdict::Reset; }
                if self.rst_in_window(hdr.seq) { RstVerdict::Challenge } else { RstVerdict::Drop }
            }
        }
    }

    /// Admit one out-of-window or challenge answer per rate-limit interval.
    /// # C: O(1)
    pub(crate) fn admit_oow_ack(&mut self, now_ns: u64) -> bool {
        let now_ms = ((now_ns / 1_000_000) as u32).max(1);
        if self.last_oow_ack_ms != 0
            && u64::from(now_ms.wrapping_sub(self.last_oow_ack_ms)) < OOW_RATELIMIT_MS { return false; }
        self.last_oow_ack_ms = now_ms;
        true
    }

    /// Apply a received reset. # C: O(1)
    pub(super) fn rst_input(&mut self, hdr: &TcpHdr, now_ns: u64)
        -> Result<Option<Vec<u8>>, TcpConnError>
    {
        match self.rst_verdict(hdr) {
            RstVerdict::Drop => Ok(None),
            RstVerdict::Challenge => {
                // An out-of-order reset on a fast-opened connection that has
                // received nothing is what a middlebox interfering with fast
                // open looks like; the reset itself is not acted on.
                if self.fastopen_reset_is_blackhole() {
                    self.fastopen_confirming = false;
                    self.fastopen_blackhole_seen = true;
                }
                Ok(self.admit_oow_ack(now_ns).then(|| self.build_segment(flags::ACK, &[])))
            }
            RstVerdict::Reset => {
                let prior = self.state;
                self.state = TcpState::Closed;
                // A TIME-WAIT connection has no owner to report to.
                if prior == TcpState::TimeWait { Ok(None) } else { Err(TcpConnError::Reset) }
            }
        }
    }

    /// Everything written, FIN included, has been sent and acknowledged. # C: O(1)
    pub fn write_seq_acked(&self) -> bool {
        !self.fin_queued && self.send_buf.is_empty() && self.snd_una == self.snd_nxt
    }

    /// FIN-WAIT-2 hold of an orphan: `TCP_LINGER2`, or `fin_timeout_ns`
    /// (`net.ipv4.tcp_fin_timeout`) when unset, never shorter than 3.5
    /// retransmit timeouts. # C: O(1)
    pub fn fin_time_ns(&self, fin_timeout_ns: u64) -> u64 {
        let floor = (self.rto_ns << 2).saturating_sub(self.rto_ns >> 1);
        let hold = if self.linger2_ns == crate::tcp_conn::LINGER2_DEFAULT_NS { fin_timeout_ns }
            else { self.linger2_ns };
        hold.max(floor)
    }

    /// Enter TIME-WAIT; its hold starts now. # C: O(1)
    pub(crate) fn enter_time_wait(&mut self, now_ns: u64) {
        self.state = TcpState::TimeWait;
        self.tw_start_ns = now_ns.max(1);
        self.ooo_buf.clear();
    }

    /// Payload or an out-of-order FIN that a receive-shut FIN-WAIT connection
    /// must refuse with a reset rather than queue. # C: O(1)
    pub(super) fn refuses_data_after_close(&self, hdr: &TcpHdr, payload_len: usize) -> bool {
        if !self.rcv_shutdown || !matches!(self.state, TcpState::FinWait1 | TcpState::FinWait2) {
            return false;
        }
        let fin = u32::from((hdr.flags & flags::FIN) != 0);
        let end = hdr.seq.wrapping_add(payload_len as u32).wrapping_add(fin);
        end != hdr.seq && seq_after(end.wrapping_sub(fin), self.rcv_nxt)
    }

    /// Step-five state moves once the acknowledgement is applied. `Ok(true)`
    /// = the segment is consumed here (CLOSING and LAST-ACK finishing).
    /// # C: O(1)
    pub(super) fn fin_ack_transitions(&mut self, now_ns: u64) -> Result<bool, TcpConnError> {
        if !self.write_seq_acked() { return Ok(false); }
        match self.state {
            TcpState::FinWait1 => {
                self.state = crate::tcp_state::transition(self.state, TcpEvent::RecvFinAck)
                    .ok_or(TcpConnError::BadState)?;
                if self.orphan {
                    // `TCP_LINGER2` < 0: an orphan does not hold FIN-WAIT-2.
                    if self.linger2_ns == 0 {
                        self.state = TcpState::Closed;
                        return Err(TcpConnError::AbortOnData);
                    }
                    self.tw_start_ns = now_ns.max(1);
                }
                Ok(false)
            }
            TcpState::Closing => { self.enter_time_wait(now_ns); Ok(true) }
            TcpState::LastAck => {
                self.state = crate::tcp_state::transition(self.state, TcpEvent::RecvFinAck)
                    .ok_or(TcpConnError::BadState)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// A recyclable SYN that found no listener: TIME-WAIT stays and
    /// acknowledges it, restarting its hold. # C: O(1)
    pub fn time_wait_syn_unclaimed(&mut self, now_ns: u64) -> Vec<u8> {
        self.tw_start_ns = now_ns.max(1);
        self.build_segment(flags::ACK, &[])
    }

    /// TIME-WAIT input other than a reset: a newer SYN recycles the 4-tuple
    /// for the listener; anything else restarts the hold and, unless it is the
    /// exact next empty segment, is acknowledged. # C: O(1)
    pub(super) fn time_wait_input(&mut self, hdr: &TcpHdr, seg: &[u8], now_ns: u64)
        -> Result<Option<Vec<u8>>, TcpConnError>
    {
        let payload_len = seg.len().saturating_sub(hdr.payload_offset());
        let syn = (hdr.flags & flags::SYN) != 0;
        let fin = (hdr.flags & flags::FIN) != 0;
        let ack = (hdr.flags & flags::ACK) != 0;
        let newer_ts = self.ts_enabled && crate::tcp_hdr::parse_ts_option(seg)
            .is_some_and(|(tsval, _)| (self.ts_recent.wrapping_sub(tsval) as i32) < 0);
        // The caller hands the SYN to a listener if one exists (and only then
        // closes this hold); without one the SYN is acknowledged below.
        if syn && !ack && (seq_after(hdr.seq, self.rcv_nxt) || newer_ts) {
            return Err(TcpConnError::TimeWaitSyn);
        }
        let end = hdr.seq.wrapping_add(payload_len as u32)
            .wrapping_add(u32::from(syn)).wrapping_add(u32::from(fin));
        if hdr.seq == self.rcv_nxt && end == hdr.seq {
            self.tw_start_ns = now_ns.max(1);
            return Ok(None);
        }
        if ack { self.tw_start_ns = now_ns.max(1); }
        // Only a pure acknowledgement or a SYN can be half of an ACK loop, so
        // only those are rate limited.
        let limited = (syn || end == hdr.seq) && !self.admit_oow_ack(now_ns);
        if limited { return Ok(None); }
        Ok(Some(self.build_segment(flags::ACK, &[])))
    }
}
