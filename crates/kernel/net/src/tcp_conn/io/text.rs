//! Segment text and acknowledgement application shared by every
//! synchronized state.

use crate::tcp_conn::TcpConn;
use crate::tcp_hdr::{flags, TcpHdr};

/// Out-of-order bytes held per connection before further ones are dropped.
const OOO_CAP: usize = 64 * 1024;

impl TcpConn {
    /// Queue in-order payload (draining any out-of-order run it completes) or
    /// hold an out-of-order segment. Returns whether the peer's FIN is now
    /// in sequence; the caller consumes its sequence number. # C: O(payload)
    pub(super) fn accept_segment_text(&mut self, hdr: &TcpHdr, payload: &[u8],
        urgent: Option<(u32, u8)>, has_fin: bool, timestamp_ns: u64) -> bool
    {
        if !payload.is_empty() {
            self.note_rcv_mss(payload.len());
            self.data_segs_in = self.data_segs_in.saturating_add(1);
        }
        if hdr.seq != self.rcv_nxt {
            let diff = hdr.seq.wrapping_sub(self.rcv_nxt);
            if (diff & 0x8000_0000) == 0 && diff != 0 {
                let used: usize = self.ooo_buf.values().map(|segment| segment.payload.len()).sum();
                if used + payload.len() <= OOO_CAP {
                    if let alloc::collections::btree_map::Entry::Vacant(entry) = self.ooo_buf.entry(hdr.seq) {
                        entry.insert(crate::tcp_conn::OutOfOrderSegment {
                            payload: payload.to_vec(), timestamp_ns, urgent, fin: has_fin,
                        });
                        self.rcv_ooopack = self.rcv_ooopack.saturating_add(1);
                        self.note_fastopen_ofo_fin_blackhole();
                    }
                }
            }
            return false;
        }
        if !payload.is_empty() {
            self.receive_payload(hdr.seq, payload, timestamp_ns);
        }
        if let Some(urgent) = urgent {
            self.urgent = Some(urgent);
            self.oob_consumed = None;
        }
        self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
        let mut received_fin = has_fin;
        while !received_fin {
            let Some((&seq, _)) = self.ooo_buf.iter().next() else { break; };
            if seq != self.rcv_nxt { break; }
            let segment = self.ooo_buf.remove(&seq).unwrap();
            let len = segment.payload.len() as u32;
            self.receive_payload(seq, &segment.payload, segment.timestamp_ns);
            if let Some(urgent) = segment.urgent {
                self.urgent = Some(urgent);
                self.oob_consumed = None;
            }
            self.rcv_nxt = self.rcv_nxt.wrapping_add(len);
            received_fin = segment.fin;
        }
        self.rcv_autotune();
        self.note_rcv_rtt_at(crate::tcp_conn::ka_now_ns());
        received_fin
    }

    /// Apply a segment's acknowledgement: send-side advance, congestion,
    /// ECN echo, SACK scoreboard and retransmit-queue trim. # C: O(retx_q)
    pub(super) fn apply_ack(&mut self, hdr: &TcpHdr, seg: &[u8], payload_len: u32) {
        let acked = hdr.ack.wrapping_sub(self.snd_una);
        self.advance_snd_una(hdr.ack);
        self.note_delivery_acked_at(hdr.ack, crate::tcp_conn::ka_now_ns(),
            super::ecn_echo_ack(hdr));
        self.cc_on_ack(acked, payload_len);
        if self.ecn_enabled && (hdr.flags & flags::ECE) != 0 {
            crate::tcp_cc::on_ece(self);
        }
        if self.ecn_enabled && (hdr.flags & flags::CWR) != 0 {
            self.send_ece = false;
        }
        let blocks = crate::tcp_hdr::parse_sack_option(seg);
        if !blocks.is_empty() {
            self.apply_sack(&blocks);
        }
        self.trim_retx_acked(hdr.ack);
        self.refresh_chrono_at(crate::tcp_conn::ka_now_ns());
    }
}
