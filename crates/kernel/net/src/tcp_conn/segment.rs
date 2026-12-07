//! Segment construction helpers.

use alloc::vec::Vec;

use crate::tcp_conn::{TcpConn, UnackedSegment};
use crate::tcp_conn::{segment_opts, syn_opts::SynOptions};
use crate::tcp_hdr::{TcpHdr, TCP_HDR_MIN_LEN, flags};

impl TcpConn {
    pub(crate) fn build_retx(&self, s: &UnackedSegment) -> alloc::vec::Vec<u8> {
        if s.flags & flags::SYN != 0 {
            return self.build_syn_with_opts_at(s.seq, s.flags);
        }
        let urg_ptr = if s.flags & flags::URG != 0 { 1 } else { 0 };
        self.build_segment_at(s.seq, s.flags, &s.payload, urg_ptr)
    }

    /// The reset that answers a segment this connection may not act on. It is
    /// built from the OFFENDING segment, not from this side's send state: a
    /// segment carrying an acknowledgement is reset at the sequence it
    /// claimed, and one carrying none is reset at zero with the sequence it
    /// occupied acknowledged. That is what lets a peer holding real state
    /// accept the reset while a blind segment learns nothing from it. No
    /// options, and no window: nothing follows a reset.
    /// # C: O(1)
    pub(crate) fn build_rst_reply(&self, in_flags: u8, in_ack: u32, in_end_seq: u32) -> Vec<u8> {
        let (seq, ack, flag_bits) = if (in_flags & flags::ACK) != 0 {
            (in_ack, 0, flags::RST)
        } else {
            (0, in_end_seq, flags::RST | flags::ACK)
        };
        let mut buf = alloc::vec![0u8; TCP_HDR_MIN_LEN];
        let mut h = TcpHdr {
            src_port: self.local.port,
            dst_port: self.remote.port,
            seq,
            ack,
            data_offset: (TCP_HDR_MIN_LEN as u8) / 4,
            flags: flag_bits,
            window: 0,
            checksum: 0,
            urg_ptr: 0,
        };
        h.build_into_ip(self.local.ip, self.remote.ip, &mut buf);
        buf
    }

    pub fn build_segment(&mut self, mut flag_bits: u8, payload: &[u8]) -> Vec<u8> {
        if self.ecn_enabled {
            if self.send_cwr && !payload.is_empty() {
                flag_bits |= flags::CWR;
                self.send_cwr = false;
            }
            if self.send_ece && (flag_bits & flags::ACK) != 0 {
                flag_bits |= flags::ECE;
            }
        }
        self.build_segment_at(self.snd_nxt, flag_bits, payload, 0)
    }

    pub(crate) fn build_urgent_segment(&mut self, payload: &[u8]) -> Vec<u8> {
        self.build_segment_at(self.snd_nxt, flags::PSH | flags::ACK | flags::URG, payload, 1)
    }

    pub(crate) fn build_segment_at(&self, seq: u32, flag_bits: u8, payload: &[u8], urg_ptr: u16) -> Vec<u8> {
        let timestamp = self.ts_enabled.then(|| (
            crate::tcp_conn::tcp_now_ms().wrapping_add(self.ts_off), self.ts_recent));
        let option_len = segment_opts::SegmentOptions { timestamp, sacks: &[] }.encoded_len();
        let options = segment_opts::append(timestamp, &[], payload);
        let mut buf = alloc::vec![0u8; TCP_HDR_MIN_LEN + options.len()];
        buf[TCP_HDR_MIN_LEN..].copy_from_slice(&options);
        let mut h = TcpHdr {
            src_port: self.local.port,
            dst_port: self.remote.port,
            seq,
            ack: self.rcv_nxt,
            data_offset: (TCP_HDR_MIN_LEN + option_len) as u8 / 4,
            flags: flag_bits,
            window: self.current_rcv_window(),
            checksum: 0,
            urg_ptr,
        };
        h.build_into_ip(self.local.ip, self.remote.ip, &mut buf);
        buf
    }

    pub(super) fn build_syn_with_opts(&self, flag_bits: u8) -> Vec<u8> {
        self.build_syn_with_opts_at(self.snd_nxt, flag_bits)
    }

    /// Options this handshake segment carries. An opening SYN offers
    /// everything this side supports; a SYN-ACK may only echo what the peer's
    /// SYN offered, because an option the peer never asked for would be read
    /// as this side unilaterally turning a feature on. # C: O(1)
    #[cfg(test)]
    pub(crate) fn syn_options(&self, flag_bits: u8) -> SynOptions {
        self.syn_options_with_policy(flag_bits, crate::syncookies::Permitted::ALL)
    }

    /// Build handshake options admitted by the owning namespace.
    /// # C: O(1)
    pub(super) fn syn_options_with_policy(&self, flag_bits: u8,
        permitted: crate::syncookies::Permitted) -> SynOptions
    {
        let synack = (flag_bits & flags::ACK) != 0;
        let mss = if self.own_mss != 0 { self.own_mss } else { super::OWN_MSS_DEFAULT };
        SynOptions {
            mss: Some(mss),
            timestamp: (permitted.timestamps && (!synack || self.ts_enabled)).then(|| (
                self.handshake_tsval(), self.ts_recent)),
            sack_perm: permitted.sack && (!synack || self.sack_ok),
            wscale: (permitted.window_scaling && (!synack || self.wscale_ok))
                .then_some(self.snd_wscale),
            // Whatever the fast-open decision left for this handshake: a
            // freshly minted cookie for a client that asked, one under the
            // current key for a client whose cookie verified under the
            // retired one, or nothing at all.
            fastopen: self.fastopen_opt,
        }
    }

    /// The timestamp value a handshake segment carries. A cookie SYN-ACK
    /// spends the low six bits of it on the option negotiation the cookie has
    /// no room for, since nothing about this handshake is being remembered;
    /// every other segment carries the plain clock. The connection's offset is
    /// added either way, so the peer's echo is decoded by removing it.
    /// # C: O(1)
    fn handshake_tsval(&self) -> u32 {
        let now = crate::tcp_conn::tcp_now_ms();
        let base = match self.syncookie() {
            Some(_) => crate::syncookies::tsopt::init_timestamp(
                now, self.wscale_ok.then_some(self.rcv_wscale), self.sack_ok, self.ecn_enabled),
            None => now,
        };
        base.wrapping_add(self.ts_off)
    }

    pub(crate) fn build_syn_with_opts_at(&self, seq: u32, flag_bits: u8) -> Vec<u8> {
        self.build_syn_with_data(seq, flag_bits, &[])
    }

    /// A handshake segment carrying `payload`. Only an opening SYN doing a
    /// fast open ever carries one; every retransmission of it goes out empty,
    /// because the retransmit queue holds the data as its own entry.
    /// # C: O(options + payload)
    pub(crate) fn build_syn_with_data(&self, seq: u32, flag_bits: u8, payload: &[u8]) -> Vec<u8> {
        self.build_syn_with_data_policy(seq, flag_bits, payload, crate::syncookies::Permitted::ALL)
    }

    /// Build an opening segment under the owning namespace's option policy.
    /// # C: O(options + payload)
    pub(super) fn build_syn_with_data_policy(&self, seq: u32, flag_bits: u8, payload: &[u8],
        permitted: crate::syncookies::Permitted) -> Vec<u8>
    {
        let opts = self.syn_options_with_policy(flag_bits, permitted);
        let opts_len = opts.encoded_len();
        let mut buf = alloc::vec![0u8; TCP_HDR_MIN_LEN + opts_len + payload.len()];
        opts.encode(&mut buf[TCP_HDR_MIN_LEN..TCP_HDR_MIN_LEN + opts_len]);
        buf[TCP_HDR_MIN_LEN + opts_len..].copy_from_slice(payload);
        let mut h = TcpHdr {
            src_port: self.local.port,
            dst_port: self.remote.port,
            seq,
            ack: self.rcv_nxt,
            data_offset: opts.data_offset(),
            flags: flag_bits,
            window: self.current_rcv_window(),
            checksum: 0,
            urg_ptr: 0,
        };
        h.build_into_ip(self.local.ip, self.remote.ip, &mut buf);
        buf
    }
}
