//! Socket options a private socket-device control code reads or writes on
//! the host socket unchanged: the Windows value and the host value share a
//! layout, so the caller's buffer is handed to the host option. Codes with
//! a converted value or with Windows-side state are not in this table.

use net::sock_opts::sol_ip::uapi as ip;
use net::sock_opts::sol_ipv6::uapi as ip6;
use net::sock_opts::sol_socket as so;
use net::sock_opts::sol_tcp as tcp;
use super::abi::wine_ioc;

/// Host option levels.
pub const SOL_SOCKET: u64 = net::uapi::SOL_SOCKET;
pub const IPPROTO_IP: u64 = ip::SOL_IP;
pub const IPPROTO_IPV6: u64 = ip6::SOL_IPV6;
pub const IPPROTO_TCP: u64 = net::socket_args::IPPROTO_TCP as u64;

/// Socket types an option is restricted to.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum OptTypes { Any, DgramOrRaw, Raw }

/// One pass-through option: read (`get`) or write, host level and name.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct OptRule { pub get: bool, pub level: u64, pub name: u64, pub types: OptTypes }

const fn g(level: u64, name: u64, types: OptTypes) -> Option<OptRule> { Some(OptRule { get: true, level, name, types }) }
const fn s(level: u64, name: u64, types: OptTypes) -> Option<OptRule> { Some(OptRule { get: false, level, name, types }) }

/// The pass-through rule for private control code `code`. # C: O(1)
pub fn rule(code: u32) -> Option<OptRule> {
    use OptTypes::*;
    let x = code.wrapping_sub(wine_ioc(0)) >> 2;
    if wine_ioc(x) != code { return None; }
    match x {
        220 => g(SOL_SOCKET, so::SO_BROADCAST, Any),
        221 => s(SOL_SOCKET, so::SO_BROADCAST, Any),
        223 => g(SOL_SOCKET, so::SO_KEEPALIVE, Any),
        224 => s(SOL_SOCKET, so::SO_KEEPALIVE, Any),
        227 => g(SOL_SOCKET, net::uapi::SO_OOBINLINE, Any),
        228 => s(SOL_SOCKET, net::uapi::SO_OOBINLINE, Any),
        239 => s(IPPROTO_IP, ip::IP_ADD_MEMBERSHIP, Any),
        240 => s(IPPROTO_IP, ip::IP_ADD_SOURCE_MEMBERSHIP, Any),
        241 => s(IPPROTO_IP, ip::IP_BLOCK_SOURCE, Any),
        244 => s(IPPROTO_IP, ip::IP_DROP_MEMBERSHIP, Any),
        245 => s(IPPROTO_IP, ip::IP_DROP_SOURCE_MEMBERSHIP, Any),
        246 => g(IPPROTO_IP, ip::IP_HDRINCL, Raw),
        247 => s(IPPROTO_IP, ip::IP_HDRINCL, Raw),
        248 => g(IPPROTO_IP, ip::IP_MULTICAST_IF, DgramOrRaw),
        249 => s(IPPROTO_IP, ip::IP_MULTICAST_IF, DgramOrRaw),
        250 => g(IPPROTO_IP, ip::IP_MULTICAST_LOOP, DgramOrRaw),
        251 => s(IPPROTO_IP, ip::IP_MULTICAST_LOOP, DgramOrRaw),
        252 => g(IPPROTO_IP, ip::IP_MULTICAST_TTL, DgramOrRaw),
        253 => s(IPPROTO_IP, ip::IP_MULTICAST_TTL, DgramOrRaw),
        254 => g(IPPROTO_IP, ip::IP_OPTIONS, Any),
        255 => s(IPPROTO_IP, ip::IP_OPTIONS, Any),
        256 => g(IPPROTO_IP, ip::IP_PKTINFO, DgramOrRaw),
        257 => s(IPPROTO_IP, ip::IP_PKTINFO, DgramOrRaw),
        258 => g(IPPROTO_IP, ip::IP_TOS, Any),
        259 => s(IPPROTO_IP, ip::IP_TOS, Any),
        260 => g(IPPROTO_IP, ip::IP_TTL, Any),
        261 => s(IPPROTO_IP, ip::IP_TTL, Any),
        262 => s(IPPROTO_IP, ip::IP_UNBLOCK_SOURCE, Any),
        263 => g(IPPROTO_IP, ip::IP_UNICAST_IF, Any),
        264 => s(IPPROTO_IP, ip::IP_UNICAST_IF, Any),
        265 => s(IPPROTO_IPV6, ip6::IPV6_ADD_MEMBERSHIP, Any),
        266 => g(IPPROTO_IPV6, ip6::IPV6_DONTFRAG, Any),
        267 => s(IPPROTO_IPV6, ip6::IPV6_DONTFRAG, Any),
        268 => s(IPPROTO_IPV6, ip6::IPV6_DROP_MEMBERSHIP, Any),
        269 => g(IPPROTO_IPV6, ip6::IPV6_MULTICAST_HOPS, DgramOrRaw),
        270 => s(IPPROTO_IPV6, ip6::IPV6_MULTICAST_HOPS, DgramOrRaw),
        271 => g(IPPROTO_IPV6, ip6::IPV6_MULTICAST_IF, DgramOrRaw),
        272 => s(IPPROTO_IPV6, ip6::IPV6_MULTICAST_IF, DgramOrRaw),
        273 => g(IPPROTO_IPV6, ip6::IPV6_MULTICAST_LOOP, DgramOrRaw),
        274 => s(IPPROTO_IPV6, ip6::IPV6_MULTICAST_LOOP, DgramOrRaw),
        275 => g(IPPROTO_IPV6, ip6::IPV6_UNICAST_HOPS, Any),
        276 => s(IPPROTO_IPV6, ip6::IPV6_UNICAST_HOPS, Any),
        277 => g(IPPROTO_IPV6, ip6::IPV6_UNICAST_IF, Any),
        278 => s(IPPROTO_IPV6, ip6::IPV6_UNICAST_IF, Any),
        279 => g(IPPROTO_IPV6, ip6::IPV6_V6ONLY, Any),
        284 => g(IPPROTO_TCP, tcp::TCP_NODELAY, Any),
        285 => s(IPPROTO_TCP, tcp::TCP_NODELAY, Any),
        286 => g(IPPROTO_IPV6, ip6::IPV6_RECVHOPLIMIT, DgramOrRaw),
        287 => s(IPPROTO_IPV6, ip6::IPV6_RECVHOPLIMIT, DgramOrRaw),
        288 => g(IPPROTO_IPV6, ip6::IPV6_RECVPKTINFO, DgramOrRaw),
        289 => s(IPPROTO_IPV6, ip6::IPV6_RECVPKTINFO, DgramOrRaw),
        290 => g(IPPROTO_IPV6, ip6::IPV6_RECVTCLASS, DgramOrRaw),
        291 => s(IPPROTO_IPV6, ip6::IPV6_RECVTCLASS, DgramOrRaw),
        293 => g(IPPROTO_IP, ip::IP_RECVTTL, DgramOrRaw),
        294 => s(IPPROTO_IP, ip::IP_RECVTTL, DgramOrRaw),
        295 => g(IPPROTO_IP, ip::IP_RECVTOS, DgramOrRaw),
        296 => s(IPPROTO_IP, ip::IP_RECVTOS, DgramOrRaw),
        299 => g(IPPROTO_TCP, tcp::TCP_KEEPIDLE, Any),
        300 => s(IPPROTO_TCP, tcp::TCP_KEEPIDLE, Any),
        301 => g(IPPROTO_TCP, tcp::TCP_KEEPCNT, Any),
        302 => s(IPPROTO_TCP, tcp::TCP_KEEPCNT, Any),
        303 => g(IPPROTO_TCP, tcp::TCP_KEEPINTVL, Any),
        304 => s(IPPROTO_TCP, tcp::TCP_KEEPINTVL, Any),
        _ => None,
    }
}

/// Whether an option restricted to `types` applies to host socket type
/// `sock_type`. # C: O(1)
pub fn types_admit(types: OptTypes, sock_type: u32) -> bool {
    use net::socket_args::{SOCK_DGRAM, SOCK_RAW};
    match types { OptTypes::Any => true, OptTypes::DgramOrRaw => sock_type == SOCK_DGRAM || sock_type == SOCK_RAW, OptTypes::Raw => sock_type == SOCK_RAW }
}
