//! The peer an unspecified datagram `connect` destination names: an IPv4
//! route to `0.0.0.0` leads to the socket's own source, else loopback; an
//! IPv6 connect to `::` means loopback in the family of the socket's name.

use crate::{Ipv4Addr, Ipv6Addr};

/// IPv4 destination `dst` as the route resolves it for source `local`. # C: O(1)
pub fn v4(dst: Ipv4Addr, local: Ipv4Addr) -> Ipv4Addr {
    if !dst.is_unspecified() { return dst; }
    if local.is_unspecified() { Ipv4Addr::LOOPBACK } else { local }
}

/// IPv6 destination `dst` for a socket named `local`. # C: O(1)
pub fn v6(dst: Ipv6Addr, local: Ipv6Addr) -> Ipv6Addr {
    let local4 = local.to_v4_mapped();
    if dst.is_unspecified() {
        return if local4.is_some() { Ipv6Addr::from_v4_mapped(Ipv4Addr::LOOPBACK) }
               else { Ipv6Addr::LOOPBACK };
    }
    match dst.to_v4_mapped() {
        Some(ip) => Ipv6Addr::from_v4_mapped(v4(ip, local4.unwrap_or(Ipv4Addr::ANY))),
        None => dst,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unspecified_v4_destination_is_own_source_or_loopback() {
        let own = Ipv4Addr::new(10, 0, 2, 15);
        assert_eq!(v4(Ipv4Addr::ANY, Ipv4Addr::ANY), Ipv4Addr::LOOPBACK);
        assert_eq!(v4(Ipv4Addr::ANY, own), own);
        assert_eq!(v4(own, Ipv4Addr::ANY), own);
    }

    #[test]
    fn unspecified_v6_destination_is_loopback_of_the_named_family() {
        let mapped_lo = Ipv6Addr::from_v4_mapped(Ipv4Addr::LOOPBACK);
        assert_eq!(v6(Ipv6Addr::ANY, Ipv6Addr::ANY), Ipv6Addr::LOOPBACK);
        assert_eq!(v6(Ipv6Addr::ANY, Ipv6Addr::from_v4_mapped(Ipv4Addr::new(10, 0, 2, 15))),
            mapped_lo);
        assert_eq!(v6(Ipv6Addr::from_v4_mapped(Ipv4Addr::ANY), Ipv6Addr::ANY), mapped_lo);
        assert_eq!(v6(Ipv6Addr::LOOPBACK, Ipv6Addr::ANY), Ipv6Addr::LOOPBACK);
    }
}
