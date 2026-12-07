//! Windows socket addresses as host socket addresses and back. The IPv4
//! record is identical on both sides; the IPv6 record differs only in its
//! family value. `127.12.34.56` is the Windows "magic loopback" address.

use alloc::vec::Vec;
use net::socket_args::{AF_INET, AF_INET6};
use sched::nt_object::socket::uapi::{WS_AF_INET, WS_AF_INET6, WS_AF_UNSPEC};

/// `sizeof(SOCKADDR_IN)` / `sizeof(struct sockaddr_in)`.
pub const SOCKADDR_IN_BYTES: usize = 16;
/// `sizeof(SOCKADDR_IN6)` / `sizeof(struct sockaddr_in6)`.
pub const SOCKADDR_IN6_BYTES: usize = 28;
/// The loopback address Windows reserves for "this machine, any interface".
pub const MAGIC_LOOPBACK: [u8; 4] = [127, 12, 34, 56];
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

/// One host socket address.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct UnixAddr { pub bytes: [u8; SOCKADDR_IN6_BYTES], pub len: usize }

impl UnixAddr {
    pub fn as_bytes(&self) -> &[u8] { &self.bytes[..self.len] }
    pub fn family(&self) -> u16 { u16::from_ne_bytes([self.bytes[0], self.bytes[1]]) }
    /// The IPv4 address bytes, for an IPv4 address. # C: O(1)
    pub fn inet4_addr(&self) -> Option<[u8; 4]> {
        (self.family() == AF_INET as u16).then(|| [self.bytes[4], self.bytes[5], self.bytes[6], self.bytes[7]])
    }
    pub fn set_inet4_addr(&mut self, addr: [u8; 4]) { self.bytes[4..8].copy_from_slice(&addr); }
    /// The port in network order bytes. # C: O(1)
    pub fn port(&self) -> u16 { u16::from_be_bytes([self.bytes[2], self.bytes[3]]) }
    pub fn set_port(&mut self, port: u16) { self.bytes[2..4].copy_from_slice(&port.to_be_bytes()); }
}

/// Host address for Windows address `win` (`sockaddr_to_unix`); `None` for
/// an unknown family or a short record (`STATUS_INVALID_ADDRESS`). An
/// unspecified family names an all-zero address of the length's shape. # C: O(1)
pub fn win_to_unix(win: &[u8]) -> Option<UnixAddr> {
    let family = u16::from_le_bytes(win.get(0..2)?.try_into().ok()?);
    let mut out = UnixAddr { bytes: [0; SOCKADDR_IN6_BYTES], len: 0 };
    match family {
        WS_AF_INET => {
            if win.len() < SOCKADDR_IN_BYTES { return None; }
            out.bytes[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            out.bytes[2..8].copy_from_slice(&win[2..8]);
            out.len = SOCKADDR_IN_BYTES;
        }
        WS_AF_INET6 => {
            if win.len() < SOCKADDR_IN6_BYTES { return None; }
            out.bytes[..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
            out.bytes[2..SOCKADDR_IN6_BYTES].copy_from_slice(&win[2..SOCKADDR_IN6_BYTES]);
            out.len = SOCKADDR_IN6_BYTES;
        }
        WS_AF_UNSPEC => out.len = if win.len() == SOCKADDR_IN6_BYTES { SOCKADDR_IN6_BYTES } else { SOCKADDR_IN_BYTES },
        _ => return None,
    }
    Some(out)
}

/// Windows address for host address `unix` (`sockaddr_from_unix`), cut to
/// `cap` bytes: `None` when it does not fit or the family is unknown, an
/// empty record for an unspecified family. # C: O(1)
pub fn unix_to_win(unix: &[u8], cap: usize) -> Option<Vec<u8>> {
    let family = u16::from_ne_bytes(unix.get(0..2)?.try_into().ok()?);
    let (ws_family, len) = match u32::from(family) {
        AF_INET => (WS_AF_INET, SOCKADDR_IN_BYTES),
        AF_INET6 => (WS_AF_INET6, SOCKADDR_IN6_BYTES),
        f if f == net::socket_args::AF_UNSPEC => return Some(Vec::new()),
        _ => return None,
    };
    if cap < len || unix.len() < len { return None; }
    let mut out = alloc::vec![0u8; len];
    out[..2].copy_from_slice(&ws_family.to_le_bytes());
    if len == SOCKADDR_IN_BYTES { out[2..8].copy_from_slice(&unix[2..8]); }
    else { out[2..len].copy_from_slice(&unix[2..len]); }
    Some(out)
}

/// The address a connect actually targets: the magic loopback is the
/// loopback. # C: O(1)
pub fn connect_target(mut addr: UnixAddr) -> UnixAddr {
    if addr.inet4_addr() == Some(MAGIC_LOOPBACK) { addr.set_inet4_addr(LOOPBACK); }
    addr
}

/// The address a bind actually binds: the magic loopback binds every
/// interface. # C: O(1)
pub fn bind_target(mut addr: UnixAddr) -> UnixAddr {
    if addr.inet4_addr() == Some(MAGIC_LOOPBACK) { addr.set_inet4_addr([0; 4]); }
    addr
}

/// The all-interfaces, any-port address of Windows family `ws_family`; an
/// unsupported family has none. # C: O(1)
pub fn any_addr(ws_family: u16) -> Option<UnixAddr> {
    let mut out = UnixAddr { bytes: [0; SOCKADDR_IN6_BYTES], len: 0 };
    let (family, len) = match ws_family { WS_AF_INET => (AF_INET, SOCKADDR_IN_BYTES), WS_AF_INET6 => (AF_INET6, SOCKADDR_IN6_BYTES), _ => return None };
    out.bytes[..2].copy_from_slice(&(family as u16).to_ne_bytes());
    out.len = len;
    Some(out)
}

/// `sizeof(INTERFACE_INFO)`: flags, then address, broadcast address and
/// netmask, each a 24-byte `sockaddr_gen`.
pub const INTERFACE_INFO_BYTES: usize = 76;
const SOCKADDR_GEN_BYTES: usize = 24;
/// Windows `IFF_*` interface flags.
pub const WS_IFF_UP: u32 = 0x01;
pub const WS_IFF_BROADCAST: u32 = 0x02;
pub const WS_IFF_LOOPBACK: u32 = 0x04;
pub const WS_IFF_POINTTOPOINT: u32 = 0x08;
pub const WS_IFF_MULTICAST: u32 = 0x10;

/// One `INTERFACE_INFO` for IPv4 address `addr` with netmask `mask`
/// (network order) and Windows flags `flags`; the broadcast address is
/// filled only for a broadcast interface. # C: O(1)
pub fn interface_info(flags: u32, addr: [u8; 4], mask: [u8; 4]) -> [u8; INTERFACE_INFO_BYTES] {
    let mut out = [0u8; INTERFACE_INFO_BYTES];
    out[..4].copy_from_slice(&flags.to_le_bytes());
    let mut put = |slot: usize, ip: [u8; 4]| {
        let at = 4 + slot * SOCKADDR_GEN_BYTES;
        out[at..at + 2].copy_from_slice(&WS_AF_INET.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&ip);
    };
    put(0, addr);
    if flags & WS_IFF_BROADCAST != 0 {
        let bcast = core::array::from_fn(|i| addr[i] | !mask[i]);
        put(1, bcast);
    }
    put(2, mask);
    out
}
