// The one ICMPv6 error sender: eligibility, source choice, route, emit.

use crate::addr::{IpProto, Ipv6Addr, NetIfaceId};
use crate::stack::NetStack;

impl NetStack {
    /// Answer `invoking`, received on `ingress`, with one ICMPv6 error.
    ///
    /// The source is the invoking destination when this host owns it as a
    /// unicast address, otherwise the address selected for the route back. A
    /// link-scoped originator is answered on the interface it arrived on.
    /// Failures stay inside the error path: they count `Icmp6OutErrors` and
    /// never fail the receive that provoked them.
    /// # Ctx: NET_RX bottom half (or the hosted equivalent)
    /// # C: O(N routes + quote)
    pub(crate) fn send_ipv6_error(&self, net_ns: u64, ingress: NetIfaceId, typ: u8, code: u8,
        info: u32, invoking: &[u8])
    {
        if !crate::icmpv6_error::may_send(invoking, typ, code, info) { return; }
        let Ok(hdr) = crate::ipv6::Ipv6Hdr::parse(invoking) else { return };
        let to = hdr.src;
        let owned = (!hdr.dst.is_multicast() && self.v6_dst_is_local(ingress, hdr.dst))
            .then_some(hdr.dst);
        let path = if to.is_link_local() {
            Some((ingress, to, owned.or_else(|| self.v6_select_source(ingress, to, None))))
        } else {
            self.routes6.lookup_policy_in(net_ns, to, self.policy_rules()).map(|route| (
                route.iface, crate::route6::next_hop6_for(route.gateway, to),
                owned.or_else(|| self.v6_select_source(route.iface, to, route.src_hint)),
            ))
        };
        let Some((iface, next_hop, Some(src))) = path else {
            crate::mib6::bump_icmp(net_ns, crate::mib6::Icmp6Mib::OutErrors);
            return;
        };
        let message = crate::icmpv6_error::build(src, to, typ, code, info, invoking);
        if self.emit_ipv6_error(net_ns, iface, next_hop, src, to, &message) {
            crate::mib6::bump_icmp(net_ns, crate::mib6::Icmp6Mib::OutMsgs);
            crate::mib6::bump_icmp_type(net_ns, true, typ);
        } else {
            crate::mib6::bump_icmp(net_ns, crate::mib6::Icmp6Mib::OutErrors);
        }
    }

    fn emit_ipv6_error(&self, net_ns: u64, iface: NetIfaceId, next_hop: Ipv6Addr,
        src: Ipv6Addr, to: Ipv6Addr, message: &[u8]) -> bool
    {
        let Some(egress) = self.ifaces.acquire_egress_in_ns(iface, net_ns) else { return false };
        self.xmit_ipv6_l4_on_iface(iface, egress, next_hop, src, to, IpProto::Icmpv6, message)
            .is_ok()
    }
}
