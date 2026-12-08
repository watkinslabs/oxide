// ICMPv6 error emission policy (RFC 4443 §2.4) and wire shape: which invoking
// packets may draw an error, and the message quoting them. Pure — the stack
// owner (`stack_ipv6::icmp_error`) supplies addresses and the route.

use crate::addr::Ipv6Addr;
use crate::ipv6::IPV6_HDR_LEN;
use crate::icmpv6::ICMPV6_HDR_LEN;

pub const ICMPV6_TYPE_DEST_UNREACH: u8 = 1;
pub const ICMPV6_TYPE_TIME_EXCEED:  u8 = 3;
pub const ICMPV6_TYPE_PARAMPROB:    u8 = 4;
/// Types at or above this are informational, below it errors.
pub const ICMPV6_INFOMSG_MASK: u8 = 0x80;
pub const ICMPV6_PORT_UNREACH: u8 = 4;
pub const ICMPV6_UNK_OPTION:   u8 = 2;
/// IPv6 minimum link MTU; an error message never exceeds it.
pub const IPV6_MIN_MTU: usize = 1_280;
/// Bytes of the invoking packet one error may quote.
pub const ICMPV6_ERROR_QUOTE_MAX: usize = IPV6_MIN_MTU - IPV6_HDR_LEN - ICMPV6_HDR_LEN;
/// Option-type bits of an unrecognised option that ask for an error even when
/// the packet's destination was multicast.
const OPT_ACTION_MASK: u8 = 0xc0;
const OPT_ACTION_ICMP_ANY_DST: u8 = 0x80;

/// Whether an invoking packet may draw an ICMPv6 error of `typ`/`code`.
///
/// Refuses: a truncated header; a multicast destination, except for Packet
/// Too Big and for an unrecognised option whose action bits demand an error;
/// an unspecified or multicast source; and an invoking ICMPv6 error message,
/// or one whose type byte is absent from a first fragment. # C: O(headers)
pub fn may_send(invoking: &[u8], typ: u8, code: u8, info: u32) -> bool {
    let Ok(hdr) = crate::ipv6::Ipv6Hdr::parse(invoking) else { return false };
    if hdr.dst.is_multicast() && typ != crate::icmpv6::ICMPV6_TYPE_PACKET_TOO_BIG
        && !(typ == ICMPV6_TYPE_PARAMPROB && code == ICMPV6_UNK_OPTION
            && option_demands_error(invoking, info))
    { return false; }
    if hdr.src.is_unspecified() || hdr.src.is_multicast() { return false; }
    !answers_icmp_error(hdr.next_header, &invoking[IPV6_HDR_LEN..])
}

fn option_demands_error(invoking: &[u8], offset: u32) -> bool {
    invoking.get(offset as usize)
        .is_some_and(|option| option & OPT_ACTION_MASK == OPT_ACTION_ICMP_ANY_DST)
}

/// True when the invoking upper layer is an ICMPv6 error, or an ICMPv6 header
/// whose type is missing. A malformed extension chain does not block the
/// error; a later fragment without the type byte does not either.
fn answers_icmp_error(next_header: u8, payload: &[u8]) -> bool {
    let (next, body, later_fragment) = match crate::ipv6_ext::walk(next_header, payload) {
        Ok(crate::ipv6_ext::ExtWalk::Done { next_header, payload }) => (next_header, payload, false),
        Ok(crate::ipv6_ext::ExtWalk::Fragment { next_header, offset, payload, .. }) =>
            (next_header, payload, offset != 0),
        Err(_) => return false,
    };
    if next != crate::icmpv6::IPPROTO_ICMPV6 { return false; }
    match body.first() {
        None => !later_fragment,
        Some(typ) => typ & ICMPV6_INFOMSG_MASK == 0,
    }
}

/// One ICMPv6 error message from `src` to `dst`, quoting as much of the
/// invoking packet as fits the minimum MTU, checksum set. # C: O(quote)
pub fn build(src: Ipv6Addr, dst: Ipv6Addr, typ: u8, code: u8, info: u32,
    invoking: &[u8]) -> alloc::vec::Vec<u8>
{
    let quote = &invoking[..invoking.len().min(ICMPV6_ERROR_QUOTE_MAX)];
    let mut message = alloc::vec![0u8; ICMPV6_HDR_LEN + quote.len()];
    message[0] = typ;
    message[1] = code;
    message[4..8].copy_from_slice(&info.to_be_bytes());
    message[ICMPV6_HDR_LEN..].copy_from_slice(quote);
    let checksum = crate::icmpv6::checksum(&message, src, dst);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    message
}

#[cfg(test)]
#[path = "icmpv6_error_tests.rs"]
mod tests;
