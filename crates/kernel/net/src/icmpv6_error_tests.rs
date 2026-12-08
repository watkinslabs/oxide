use super::*;
use crate::addr::IpProto;

const LOCAL: Ipv6Addr = Ipv6Addr::LOOPBACK;
const PEER: Ipv6Addr = Ipv6Addr([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
const ALL_NODES: Ipv6Addr = Ipv6Addr([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

fn packet(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, body: &[u8]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec![0u8; IPV6_HDR_LEN + body.len()];
    let mut hdr = crate::ipv6::Ipv6Hdr::build(src, dst, IpProto::Udp, body.len() as u16);
    hdr.next_header = proto;
    hdr.write_to(&mut out[..IPV6_HDR_LEN]);
    out[IPV6_HDR_LEN..].copy_from_slice(body);
    out
}

fn udp(src: Ipv6Addr, dst: Ipv6Addr) -> alloc::vec::Vec<u8> {
    packet(src, dst, IpProto::Udp as u8, &[0x9c, 0x40, 0, 9, 0, 9, 0x12, 0x34, b'x'])
}

#[test]
fn unicast_udp_draws_port_unreachable() {
    assert!(may_send(&udp(PEER, LOCAL), ICMPV6_TYPE_DEST_UNREACH, ICMPV6_PORT_UNREACH, 0));
}

#[test]
fn multicast_destination_draws_only_packet_too_big_or_demanding_option() {
    let invoking = udp(PEER, ALL_NODES);
    assert!(!may_send(&invoking, ICMPV6_TYPE_DEST_UNREACH, ICMPV6_PORT_UNREACH, 0));
    assert!(may_send(&invoking, crate::icmpv6::ICMPV6_TYPE_PACKET_TOO_BIG, 0, 1_280));
    // Hop-by-hop header carrying one unrecognised option at offset 42.
    let mut hbh = alloc::vec![IpProto::Udp as u8, 0, 0x80, 0, 0, 0, 0, 0];
    let demanding = packet(PEER, ALL_NODES, 0, &hbh);
    assert!(may_send(&demanding, ICMPV6_TYPE_PARAMPROB, ICMPV6_UNK_OPTION, 42));
    hbh[2] = 0xc0;
    let unicast_only = packet(PEER, ALL_NODES, 0, &hbh);
    assert!(!may_send(&unicast_only, ICMPV6_TYPE_PARAMPROB, ICMPV6_UNK_OPTION, 42));
}

#[test]
fn source_that_names_no_single_node_draws_nothing() {
    assert!(!may_send(&udp(Ipv6Addr::ANY, LOCAL), ICMPV6_TYPE_DEST_UNREACH,
        ICMPV6_PORT_UNREACH, 0));
    assert!(!may_send(&udp(ALL_NODES, LOCAL), ICMPV6_TYPE_DEST_UNREACH,
        ICMPV6_PORT_UNREACH, 0));
}

#[test]
fn icmpv6_error_is_never_answered_but_informational_is() {
    let proto = crate::icmpv6::IPPROTO_ICMPV6;
    let error = packet(PEER, LOCAL, proto, &[ICMPV6_TYPE_DEST_UNREACH, 4, 0, 0, 0, 0, 0, 0]);
    assert!(!may_send(&error, ICMPV6_TYPE_PARAMPROB, 0, 0));
    let echo = packet(PEER, LOCAL, proto,
        &[crate::icmpv6::ICMPV6_TYPE_ECHO_REQUEST, 0, 0, 0, 0, 0, 0, 0]);
    assert!(may_send(&echo, ICMPV6_TYPE_PARAMPROB, 0, 0));
    assert!(!may_send(&packet(PEER, LOCAL, proto, &[]), ICMPV6_TYPE_PARAMPROB, 0, 0),
        "a first-fragment ICMPv6 header without its type byte is not answered");
}

#[test]
fn message_quotes_up_to_minimum_mtu_with_valid_checksum() {
    let big = packet(PEER, LOCAL, IpProto::Udp as u8, &[0u8; 1_400]);
    let message = build(LOCAL, PEER, ICMPV6_TYPE_DEST_UNREACH, ICMPV6_PORT_UNREACH, 0, &big);
    assert_eq!(message.len() + IPV6_HDR_LEN, IPV6_MIN_MTU);
    assert_eq!(&message[ICMPV6_HDR_LEN..], &big[..ICMPV6_ERROR_QUOTE_MAX]);
    assert_eq!((message[0], message[1]), (ICMPV6_TYPE_DEST_UNREACH, ICMPV6_PORT_UNREACH));
    assert_eq!(u16::from_be_bytes([message[2], message[3]]),
        crate::icmpv6::checksum(&message, LOCAL, PEER));
    let small = udp(PEER, LOCAL);
    let info = build(LOCAL, PEER, ICMPV6_TYPE_PARAMPROB, 0, 0x0102_0304, &small);
    assert_eq!(&info[4..8], &[1, 2, 3, 4]);
    assert_eq!(&info[ICMPV6_HDR_LEN..], &small[..]);
}
