//! Socket-device (`\Device\Afd`) control codes, the parameter records the
//! Windows socket library passes with them, and the address, family, type
//! and protocol translation between Windows and host sockets. x86-64
//! records only: 32-bit callers are not admitted.

use alloc::vec::Vec;
use net::socket_args::{AF_INET, AF_INET6, AF_UNSPEC};
use sched::nt_object::socket::uapi::*;

const FILE_DEVICE_BEEP: u32 = 0x1;
const FILE_DEVICE_NETWORK: u32 = 0x12;
const METHOD_BUFFERED: u32 = 0;
const METHOD_NEITHER: u32 = 3;
const fn ctl(device: u32, function: u32, method: u32) -> u32 { (device << 16) | (function << 2) | method }
/// Private control code `x` of the socket device.
pub const fn wine_ioc(x: u32) -> u32 { ctl(FILE_DEVICE_NETWORK, x, METHOD_BUFFERED) }

pub const IOCTL_AFD_BIND: u32 = ctl(FILE_DEVICE_BEEP, 0x800, METHOD_NEITHER);
pub const IOCTL_AFD_LISTEN: u32 = ctl(FILE_DEVICE_BEEP, 0x802, METHOD_NEITHER);
pub const IOCTL_AFD_RECV: u32 = ctl(FILE_DEVICE_BEEP, 0x805, METHOD_NEITHER);
pub const IOCTL_AFD_POLL: u32 = ctl(FILE_DEVICE_BEEP, 0x809, METHOD_BUFFERED);
pub const IOCTL_AFD_GETSOCKNAME: u32 = ctl(FILE_DEVICE_BEEP, 0x80b, METHOD_NEITHER);
pub const IOCTL_AFD_EVENT_SELECT: u32 = ctl(FILE_DEVICE_BEEP, 0x821, METHOD_NEITHER);
pub const IOCTL_AFD_GET_EVENTS: u32 = ctl(FILE_DEVICE_BEEP, 0x822, METHOD_NEITHER);
pub const IOCTL_AFD_WINE_CREATE: u32 = wine_ioc(200);
pub const IOCTL_AFD_WINE_ACCEPT: u32 = wine_ioc(201);
pub const IOCTL_AFD_WINE_ACCEPT_INTO: u32 = wine_ioc(202);
pub const IOCTL_AFD_WINE_CONNECT: u32 = wine_ioc(203);
pub const IOCTL_AFD_WINE_SHUTDOWN: u32 = wine_ioc(204);
pub const IOCTL_AFD_WINE_RECVMSG: u32 = wine_ioc(205);
pub const IOCTL_AFD_WINE_SENDMSG: u32 = wine_ioc(206);
pub const IOCTL_AFD_WINE_TRANSMIT: u32 = wine_ioc(207);
pub const IOCTL_AFD_WINE_ADDRESS_LIST_CHANGE: u32 = wine_ioc(208);
pub const IOCTL_AFD_WINE_FIONBIO: u32 = wine_ioc(209);
pub const IOCTL_AFD_WINE_COMPLETE_ASYNC: u32 = wine_ioc(210);
pub const IOCTL_AFD_WINE_FIONREAD: u32 = wine_ioc(211);
pub const IOCTL_AFD_WINE_SIOCATMARK: u32 = wine_ioc(212);
pub const IOCTL_AFD_WINE_GET_INTERFACE_LIST: u32 = wine_ioc(213);
pub const IOCTL_AFD_WINE_KEEPALIVE_VALS: u32 = wine_ioc(214);
pub const IOCTL_AFD_WINE_MESSAGE_SELECT: u32 = wine_ioc(215);
pub const IOCTL_AFD_WINE_GETPEERNAME: u32 = wine_ioc(216);
pub const IOCTL_AFD_WINE_DEFER: u32 = wine_ioc(217);
pub const IOCTL_AFD_WINE_GET_INFO: u32 = wine_ioc(218);
pub const IOCTL_AFD_WINE_GET_SO_ACCEPTCONN: u32 = wine_ioc(219);
pub const IOCTL_AFD_WINE_GET_SO_ERROR: u32 = wine_ioc(222);
pub const IOCTL_AFD_WINE_GET_SO_LINGER: u32 = wine_ioc(225);
pub const IOCTL_AFD_WINE_SET_SO_LINGER: u32 = wine_ioc(226);
pub const IOCTL_AFD_WINE_SET_SO_RCVBUF: u32 = wine_ioc(229);
pub const IOCTL_AFD_WINE_GET_SO_RCVBUF: u32 = wine_ioc(230);
pub const IOCTL_AFD_WINE_SET_SO_RCVTIMEO: u32 = wine_ioc(231);
pub const IOCTL_AFD_WINE_GET_SO_RCVTIMEO: u32 = wine_ioc(232);
pub const IOCTL_AFD_WINE_GET_SO_REUSEADDR: u32 = wine_ioc(233);
pub const IOCTL_AFD_WINE_SET_SO_REUSEADDR: u32 = wine_ioc(234);
pub const IOCTL_AFD_WINE_SET_SO_SNDBUF: u32 = wine_ioc(235);
pub const IOCTL_AFD_WINE_GET_SO_SNDBUF: u32 = wine_ioc(236);
pub const IOCTL_AFD_WINE_GET_SO_SNDTIMEO: u32 = wine_ioc(237);
pub const IOCTL_AFD_WINE_SET_SO_SNDTIMEO: u32 = wine_ioc(238);
pub const IOCTL_AFD_WINE_GET_IP_DONTFRAGMENT: u32 = wine_ioc(242);
pub const IOCTL_AFD_WINE_SET_IP_DONTFRAGMENT: u32 = wine_ioc(243);
pub const IOCTL_AFD_WINE_SET_IPV6_V6ONLY: u32 = wine_ioc(280);
pub const IOCTL_AFD_WINE_GET_IPX_PTYPE: u32 = wine_ioc(281);
pub const IOCTL_AFD_WINE_SET_IPX_PTYPE: u32 = wine_ioc(282);
pub const IOCTL_AFD_WINE_GET_IRLMP_ENUMDEVICES: u32 = wine_ioc(283);
pub const IOCTL_AFD_WINE_GET_SO_CONNECT_TIME: u32 = wine_ioc(292);
pub const IOCTL_AFD_WINE_GET_SO_EXCLUSIVEADDRUSE: u32 = wine_ioc(297);
pub const IOCTL_AFD_WINE_SET_SO_EXCLUSIVEADDRUSE: u32 = wine_ioc(298);

/// Whether `code` is a socket-device control code at all. # C: O(1)
pub fn is_afd_code(code: u32) -> bool {
    let device = code >> 16;
    device == FILE_DEVICE_BEEP || device == FILE_DEVICE_NETWORK
}

/// Status carrying a Winsock error the way the object server reports one.
pub const fn win32_status(error: u32) -> u32 { 0xc001_0000 | error }

/// Windows `MSG_*` receive and send flags.
pub const WS_MSG_OOB: u32 = 0x0001;
pub const WS_MSG_PEEK: u32 = 0x0002;
pub const WS_MSG_WAITALL: u32 = 0x0008;
pub const WS_MSG_PARTIAL: u32 = 0x8000;
pub const WS_MSG_TRUNC: u32 = 0x0100;
pub const WS_MSG_CTRUNC: u32 = 0x0200;
/// `IOCTL_AFD_RECV` message and receive flags.
pub const AFD_MSG_NOT_OOB: u32 = 0x0020;
pub const AFD_MSG_OOB: u32 = 0x0040;
pub const AFD_MSG_PEEK: u32 = 0x0080;
pub const AFD_MSG_WAITALL: u32 = 0x4000;
pub const AFD_RECV_FORCE_ASYNC: u32 = 0x2;

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> { Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?)) }
fn u64_at(bytes: &[u8], at: usize) -> Option<u64> { Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?)) }
fn i32_at(bytes: &[u8], at: usize) -> Option<i32> { u32_at(bytes, at).map(|v| v as i32) }

/// `struct afd_create_params`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CreateParams { pub family: i32, pub ty: i32, pub protocol: i32, pub flags: u32 }
pub const CREATE_PARAMS_BYTES: usize = 16;
impl CreateParams {
    /// Exactly one record, else `None` (`STATUS_INVALID_PARAMETER`). # C: O(1)
    pub fn parse(input: &[u8]) -> Option<Self> {
        if input.len() != CREATE_PARAMS_BYTES { return None; }
        Some(Self { family: i32_at(input, 0)?, ty: i32_at(input, 4)?, protocol: i32_at(input, 8)?, flags: u32_at(input, 12)? })
    }
}

/// `struct afd_listen_params`: the backlog; a short record is `None`.
pub fn listen_backlog(input: &[u8]) -> Option<i32> { if input.len() < 12 { None } else { i32_at(input, 4) } }

/// `struct afd_accept_into_params`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AcceptIntoParams { pub accept_handle: u32, pub recv_len: u32, pub local_len: u32 }
impl AcceptIntoParams {
    pub fn parse(input: &[u8]) -> Option<Self> {
        if input.len() != 12 { return None; }
        Some(Self { accept_handle: u32_at(input, 0)?, recv_len: u32_at(input, 4)?, local_len: u32_at(input, 8)? })
    }
}

/// `struct afd_connect_params` followed by the address and data to send.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectParams<'a> { pub synchronous: bool, pub addr: &'a [u8], pub data: &'a [u8] }
pub const CONNECT_PARAMS_BYTES: usize = 8;
impl<'a> ConnectParams<'a> {
    /// `None` when the record or its address does not fit
    /// (`STATUS_BUFFER_TOO_SMALL`). # C: O(1)
    pub fn parse(input: &'a [u8]) -> Option<Self> {
        if input.len() < CONNECT_PARAMS_BYTES { return None; }
        let addr_len = usize::try_from(i32_at(input, 0)?).ok()?;
        let rest = &input[CONNECT_PARAMS_BYTES..];
        if rest.len() < addr_len { return None; }
        Some(Self { synchronous: i32_at(input, 4)? != 0, addr: &rest[..addr_len], data: &rest[addr_len..] })
    }
}

/// `struct afd_recvmsg_params`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RecvmsgParams { pub control: u64, pub addr: u64, pub addr_len: u64, pub ws_flags: u64, pub force_async: bool, pub count: u32, pub buffers: u64 }
pub const RECVMSG_PARAMS_BYTES: usize = 48;
impl RecvmsgParams {
    pub fn parse(input: &[u8]) -> Option<Self> {
        if input.len() < RECVMSG_PARAMS_BYTES { return None; }
        Some(Self { control: u64_at(input, 0)?, addr: u64_at(input, 8)?, addr_len: u64_at(input, 16)?, ws_flags: u64_at(input, 24)?,
            force_async: i32_at(input, 32)? != 0, count: u32_at(input, 36)?, buffers: u64_at(input, 40)? })
    }
}

/// `struct afd_sendmsg_params`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SendmsgParams { pub addr: u64, pub addr_len: u32, pub ws_flags: u32, pub force_async: bool, pub count: u32, pub buffers: u64 }
pub const SENDMSG_PARAMS_BYTES: usize = 32;
impl SendmsgParams {
    pub fn parse(input: &[u8]) -> Option<Self> {
        if input.len() < SENDMSG_PARAMS_BYTES { return None; }
        Some(Self { addr: u64_at(input, 0)?, addr_len: u32_at(input, 8)?, ws_flags: u32_at(input, 12)?,
            force_async: i32_at(input, 16)? != 0, count: u32_at(input, 20)?, buffers: u64_at(input, 24)? })
    }
}

/// `struct afd_recv_params` (`IOCTL_AFD_RECV`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RecvParams { pub buffers: u64, pub count: u32, pub recv_flags: u32, pub msg_flags: u32 }
pub const RECV_PARAMS_BYTES: usize = 24;
impl RecvParams {
    pub fn parse(input: &[u8]) -> Option<Self> {
        if input.len() < RECV_PARAMS_BYTES { return None; }
        Some(Self { buffers: u64_at(input, 0)?, count: u32_at(input, 8)?, recv_flags: u32_at(input, 12)?, msg_flags: u32_at(input, 16)? })
    }
    /// Exactly one of not-OOB and OOB must be given. # C: O(1)
    pub fn valid(&self) -> bool {
        let oob = self.msg_flags & (AFD_MSG_NOT_OOB | AFD_MSG_OOB);
        oob != 0 && oob != (AFD_MSG_NOT_OOB | AFD_MSG_OOB)
    }
}

/// One `WSABUF` (length, then pointer).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WsaBuf { pub len: u32, pub buf: u64 }
pub const WSABUF_BYTES: usize = 16;
/// `count` buffers from their packed records. # C: O(count)
pub fn wsabufs(raw: &[u8], count: usize) -> Option<Vec<WsaBuf>> {
    (0..count).map(|i| Some(WsaBuf { len: u32_at(raw, i * WSABUF_BYTES)?, buf: u64_at(raw, i * WSABUF_BYTES + 8)? })).collect()
}

/// `struct afd_poll_params_64` header and entries.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PollSocket { pub socket: u64, pub flags: u32, pub status: u32 }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PollParams { pub timeout: i64, pub exclusive: bool, pub sockets: Vec<PollSocket> }
pub const POLL_HEADER_BYTES: usize = 16;
pub const POLL_SOCKET_BYTES: usize = 16;
impl PollParams {
    /// `None` for a record shorter than its count (`STATUS_INVALID_PARAMETER`). # C: O(count)
    pub fn parse(input: &[u8]) -> Option<Self> {
        if input.len() < POLL_HEADER_BYTES + POLL_SOCKET_BYTES { return None; }
        let count = u32_at(input, 8)? as usize;
        if input.len() < POLL_HEADER_BYTES + count.checked_mul(POLL_SOCKET_BYTES)? { return None; }
        let sockets = (0..count).map(|i| {
            let at = POLL_HEADER_BYTES + i * POLL_SOCKET_BYTES;
            Some(PollSocket { socket: u64_at(input, at)?, flags: u32_at(input, at + 8)?, status: u32_at(input, at + 12)? })
        }).collect::<Option<Vec<_>>>()?;
        Some(Self { timeout: u64_at(input, 0)? as i64, exclusive: input[12] != 0, sockets })
    }
    /// The output record: the request's timeout and exclusivity, then the
    /// signalled entries. # C: O(signalled)
    pub fn encode_output(timeout: i64, exclusive: bool, signalled: &[PollSocket]) -> Vec<u8> {
        let mut out = Vec::with_capacity(POLL_HEADER_BYTES + signalled.len() * POLL_SOCKET_BYTES);
        out.extend_from_slice(&timeout.to_le_bytes());
        out.extend_from_slice(&(signalled.len() as u32).to_le_bytes());
        out.extend_from_slice(&[u8::from(exclusive), 0, 0, 0]);
        for entry in signalled {
            out.extend_from_slice(&entry.socket.to_le_bytes());
            out.extend_from_slice(&entry.flags.to_le_bytes());
            out.extend_from_slice(&entry.status.to_le_bytes());
        }
        out
    }
}

/// `struct afd_event_select_params_64`: event handle and mask.
pub fn event_select(input: &[u8]) -> Option<(u64, u32)> {
    if input.len() < 16 { return None; }
    Some((u64_at(input, 0)?, u32_at(input, 8)?))
}

/// `struct afd_message_select_params`: handle, window, message, mask.
pub fn message_select(input: &[u8]) -> Option<(u32, u32, u32, u32)> {
    if input.len() < 16 { return None; }
    Some((u32_at(input, 0)?, u32_at(input, 4)?, u32_at(input, 8)?, u32_at(input, 12)?))
}

/// `struct afd_get_events_params`: flags, then 13 statuses.
pub const GET_EVENTS_BYTES: usize = 56;
pub fn encode_events(flags: u32, status: &[u32; AFD_POLL_BIT_COUNT]) -> Vec<u8> {
    let mut out = Vec::with_capacity(GET_EVENTS_BYTES);
    out.extend_from_slice(&flags.to_le_bytes());
    for value in status { out.extend_from_slice(&value.to_le_bytes()); }
    out
}

/// `struct tcp_keepalive`: on/off, time and interval in milliseconds.
pub fn keepalive_vals(input: &[u8]) -> Option<(bool, u32, u32)> {
    if input.len() < 12 { return None; }
    Some((u32_at(input, 0)? != 0, u32_at(input, 4)?, u32_at(input, 8)?))
}

/// Host family, type and protocol for a Windows create request, or the
/// status a create of that triple fails with. # C: O(1)
pub fn plan_create(family: i32, ty: i32, protocol: i32) -> Result<(u32, u32, u32), u32> {
    let unix_family = match family { 0 => Some(AF_UNSPEC), 2 => Some(AF_INET), 23 => Some(AF_INET6), _ => None };
    let unix_type = match ty { 1 | 2 | 3 => Some(ty as u32), _ => None };
    let unix_protocol = match protocol {
        WS_IPPROTO_IP | WS_IPPROTO_ICMP | WS_IPPROTO_IGMP | WS_IPPROTO_IPV4 | WS_IPPROTO_TCP | WS_IPPROTO_UDP
            | WS_IPPROTO_IPV6 | WS_IPPROTO_ICMPV6 | WS_IPPROTO_RAW => Some(protocol as u32),
        _ => None,
    };
    let Some(unix_protocol) = unix_protocol else {
        return Err(win32_status(if family != 0 && unix_family.is_none() { WSAEAFNOSUPPORT }
            else if ty != 0 && unix_type.is_none() { WSAESOCKTNOSUPPORT } else { WSAEPROTONOSUPPORT }));
    };
    let Some(unix_family) = unix_family else {
        return Err(win32_status(if family >= 0 && unix_type.is_none() { WSAESOCKTNOSUPPORT } else { WSAEAFNOSUPPORT }));
    };
    Ok((unix_family, unix_type.unwrap_or(0), unix_protocol))
}

/// Status a failed host `socket()` reports: `EINVAL` is an unsupported
/// type; every other error is its Winsock error. # C: O(1)
pub fn create_failure(errno: i32) -> u32 {
    if errno == syscall::errno::Errno::Einval as i32 { win32_status(WSAESOCKTNOSUPPORT) }
    else { win32_status(sched::nt_object::socket::status::wsa_error(errno)) }
}

pub use super::abi_addr::*;
