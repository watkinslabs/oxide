// The reset a TCP segment that reaches no socket is answered with: no
// connection, request or listener owns its 4-tuple (a SYN to a closed port, a
// segment for a connection this host no longer has).

use super::*;

/// Reply `(seq, ack, flags)` for a segment no socket owns: one carrying an
/// acknowledgement is reset at the sequence it acknowledged; any other is
/// reset at zero with its sequence space (payload, SYN, FIN) acknowledged.
/// `None` for a reset, which is never answered. # C: O(1)
pub(crate) fn no_socket_reply(hdr: &crate::tcp_hdr::TcpHdr, payload_len: usize)
    -> Option<(u32, u32, u8)>
{
    use crate::tcp_hdr::flags;
    if (hdr.flags & flags::RST) != 0 { return None; }
    if (hdr.flags & flags::ACK) != 0 { return Some((hdr.ack, 0, flags::RST)); }
    let advance = payload_len as u32 + u32::from((hdr.flags & flags::SYN) != 0)
        + u32::from((hdr.flags & flags::FIN) != 0);
    Some((0, hdr.seq.wrapping_add(advance), flags::RST | flags::ACK))
}

impl NetStack {
    /// Answer a segment no socket owns with a reset from the address it was
    /// sent to. Multicast destinations are never answered. # C: O(route)
    pub(super) fn send_no_socket_reset(&self, net_ns: u64, src_ip: IpAddr, dst_ip: IpAddr,
        hdr: &crate::tcp_hdr::TcpHdr, payload_len: usize) -> NetResult<()>
    {
        let Some((seq, ack, bits)) = no_socket_reply(hdr, payload_len) else { return Ok(()); };
        let multicast = match dst_ip {
            IpAddr::V4(dst) => dst.is_multicast() || dst == Ipv4Addr::BROADCAST,
            IpAddr::V6(dst) => dst.is_multicast(),
        };
        if multicast { return Ok(()); }
        let mut out = alloc::vec![0u8; crate::tcp_hdr::TCP_HDR_MIN_LEN];
        let mut reply = crate::tcp_hdr::TcpHdr {
            src_port: hdr.dst_port, dst_port: hdr.src_port, seq, ack, data_offset: 5,
            flags: bits, window: 0, checksum: 0, urg_ptr: 0,
        };
        reply.build_into_ip(dst_ip, src_ip, &mut out);
        crate::mib::bump(net_ns, crate::mib::Mib::TcpOutRsts);
        match (dst_ip, src_ip) {
            (IpAddr::V4(from), IpAddr::V4(to)) => self.send_tcp_ipv4_segment_in(net_ns, from, to,
                &out, 0, None, crate::uapi::IP_PMTUDISC_WANT, None, None,
                crate::stack_binddev::UNMARKED).map(|_| ()),
            (IpAddr::V6(from), IpAddr::V6(to)) =>
                self.send_l4_over_ipv6_in(net_ns, from, to, IpProto::Tcp, &out),
            _ => Ok(()),
        }
    }
}
