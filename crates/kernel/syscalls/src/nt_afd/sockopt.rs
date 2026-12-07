//! Socket options and the per-socket control codes answered from the host
//! socket: pass-through options (read and written with the caller's
//! buffer), converted options, the options the server keeps itself, and
//! the readable-bytes, urgent-mark, interface-list and keepalive codes.

use alloc::vec::Vec;
use net::sock_opts::sol_socket::get::Value;
use sched::nt_object::socket::status::client_ntstatus;
use sched::nt_object::socket::uapi::*;
use super::abi::*;
use super::abi_opt::{rule, types_admit, IPPROTO_IP, IPPROTO_TCP, SOL_SOCKET};
use super::issue::Call;
use super::native;

const WS_LINGER_BYTES: usize = 4;
const MS_PER_S: u32 = 1000;

fn status(raw: u32) -> u64 { u64::from(raw) }

/// Write only the caller's status block, as the option codes do. # C: O(1)
fn report(call: &Call, st: u32, info: u64) -> u64 {
    if call.report.io_status != 0 { crate::nt_file::write_io_status(call.report.io_status, u64::from(st), info); }
    status(st)
}

/// The control code's answer, or `None` for a code this file does not own. # Sleeps: may
pub(super) fn route(call: &Call, code: u32) -> Option<u64> {
    let file = call.socket.native()?;
    if let Some(opt) = rule(code) {
        if !types_admit(opt.types, native::sock_type(&file)) { return Some(status(STATUS_INVALID_PARAMETER)); }
        return Some(if opt.get { pass_get(call, &file, opt.level, opt.name) } else { pass_set(call, &file, opt.level, opt.name) });
    }
    let int_out = |value: u32| -> u64 {
        if call.out_len < 4 { return status(STATUS_BUFFER_TOO_SMALL); }
        call.reply(STATUS_SUCCESS, 4, &value.to_le_bytes(), false)
    };
    let int_in = || call.input.get(..4).map(|raw| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
    Some(match code {
        IOCTL_AFD_WINE_GET_SO_LINGER => match native::sol_value(&file, net::sock_opts::sol_socket::SO_LINGER) {
            Ok(Value::Linger { on, seconds }) => {
                let mut out = [0u8; WS_LINGER_BYTES];
                out[..2].copy_from_slice(&(on as u16).to_le_bytes());
                out[2..].copy_from_slice(&(seconds as u16).to_le_bytes());
                if uaccess::copy_to_user(call.output, &out).is_err() { return Some(status(STATUS_ACCESS_VIOLATION)); }
                report(call, STATUS_SUCCESS, WS_LINGER_BYTES as u64)
            }
            Ok(_) => status(STATUS_INVALID_PARAMETER),
            Err(errno) => status(client_ntstatus(errno)),
        },
        IOCTL_AFD_WINE_SET_SO_LINGER => {
            let Some(raw) = call.input.get(..WS_LINGER_BYTES) else { return Some(status(STATUS_ACCESS_VIOLATION)) };
            let errno = native::set_linger(&file, i32::from(u16::from_le_bytes([raw[0], raw[1]])), i32::from(u16::from_le_bytes([raw[2], raw[3]])));
            if errno != 0 { status(client_ntstatus(errno)) } else { report(call, STATUS_SUCCESS, 0) }
        }
        IOCTL_AFD_WINE_GET_IP_DONTFRAGMENT => match native::mtu_discover(&file) {
            Ok(value) => {
                let dont = u32::from(value != net::sock_opts::sol_ip::uapi::IP_PMTUDISC_DONT);
                if uaccess::copy_to_user(call.output, &dont.to_le_bytes()).is_err() { return Some(status(STATUS_ACCESS_VIOLATION)); }
                report(call, STATUS_SUCCESS, 4)
            }
            Err(errno) => status(client_ntstatus(errno)),
        },
        IOCTL_AFD_WINE_SET_IP_DONTFRAGMENT => {
            let Some(on) = int_in() else { return Some(status(STATUS_ACCESS_VIOLATION)) };
            let value = if on != 0 { net::sock_opts::sol_ip::uapi::IP_PMTUDISC_DO } else { net::sock_opts::sol_ip::uapi::IP_PMTUDISC_DONT };
            let errno = native::set_int(&file, IPPROTO_IP, net::sock_opts::sol_ip::uapi::IP_MTU_DISCOVER, value);
            if errno != 0 { status(client_ntstatus(errno)) } else { report(call, STATUS_SUCCESS, 0) }
        }
        IOCTL_AFD_WINE_SET_IPV6_V6ONLY => {
            // Changing the option succeeds on an unbound IPv4 socket.
            if native::sockname(&file).is_ok_and(|name| u32::from(name.family()) == net::socket_args::AF_INET && name.port() == 0) {
                return Some(status(STATUS_SUCCESS));
            }
            pass_set(call, &file, super::abi_opt::IPPROTO_IPV6, net::sock_opts::sol_ipv6::uapi::IPV6_V6ONLY)
        }
        IOCTL_AFD_WINE_KEEPALIVE_VALS => keepalive(call, &file),
        IOCTL_AFD_WINE_FIONREAD => {
            if call.out_len < 4 { return Some(status(STATUS_BUFFER_TOO_SMALL)); }
            // A listening socket has nothing to read.
            let value = if native::listening(&file) { 0 } else {
                match native::bytes_readable(&file) { Ok(value) => value, Err(errno) => return Some(status(client_ntstatus(errno))) }
            };
            call.reply(STATUS_SUCCESS, 0, &value.to_le_bytes(), false)
        }
        IOCTL_AFD_WINE_SIOCATMARK => {
            if call.out_len < 4 { return Some(status(STATUS_BUFFER_TOO_SMALL)); }
            // Windows reports "no urgent data pending" the other way round.
            let value = if native::oobinline(&file) { 1u32 } else {
                match native::at_mark(&file) { Ok(at) => u32::from(!at), Err(errno) => return Some(status(client_ntstatus(errno))) }
            };
            call.reply(STATUS_SUCCESS, 0, &value.to_le_bytes(), false)
        }
        IOCTL_AFD_WINE_GET_INTERFACE_LIST => interface_list(call, &file),
        IOCTL_AFD_WINE_GET_SO_ACCEPTCONN => int_out(u32::from(call.socket.with(|inner| inner.st.conn == sched::nt_object::socket::Conn::Listening))),
        IOCTL_AFD_WINE_GET_SO_ERROR => int_out(super::control::so_error(call)),
        IOCTL_AFD_WINE_GET_SO_RCVBUF => int_out(call.socket.with(|inner| inner.st.rcvbuf)),
        IOCTL_AFD_WINE_GET_SO_SNDBUF => int_out(call.socket.with(|inner| inner.st.sndbuf)),
        IOCTL_AFD_WINE_GET_SO_RCVTIMEO => int_out(call.socket.with(|inner| inner.st.rcvtimeo)),
        IOCTL_AFD_WINE_GET_SO_SNDTIMEO => int_out(call.socket.with(|inner| inner.st.sndtimeo)),
        IOCTL_AFD_WINE_GET_SO_CONNECT_TIME => int_out(super::control::connect_seconds(&call.socket)),
        IOCTL_AFD_WINE_GET_SO_REUSEADDR | IOCTL_AFD_WINE_GET_SO_EXCLUSIVEADDRUSE => {
            if call.out_len == 0 { return Some(status(STATUS_BUFFER_TOO_SMALL)); }
            let value = call.socket.with(|inner| u32::from(if code == IOCTL_AFD_WINE_GET_SO_REUSEADDR { inner.st.reuseaddr } else { inner.st.exclusiveaddruse }));
            let bytes = value.to_le_bytes();
            let take = call.out_len.min(4);
            call.reply(STATUS_SUCCESS, take as u64, &bytes[..take], false)
        }
        IOCTL_AFD_WINE_SET_SO_RCVBUF => {
            let Some(value) = int_in() else { return Some(status(STATUS_BUFFER_TOO_SMALL)) };
            let errno = native::set_int(&file, SOL_SOCKET, net::sock_opts::sol_socket::SO_RCVBUF, value.max(MIN_RCVBUF) as i32);
            if errno != 0 { return Some(status(super::control::status_of(errno))); }
            call.socket.with(|inner| inner.st.rcvbuf = value);
            call.reply(STATUS_SUCCESS, 0, &[], false)
        }
        IOCTL_AFD_WINE_SET_SO_SNDBUF => {
            let Some(value) = int_in() else { return Some(status(STATUS_BUFFER_TOO_SMALL)) };
            let errno = native::set_int(&file, SOL_SOCKET, net::sock_opts::sol_socket::SO_SNDBUF, value as i32);
            if errno != 0 { return Some(status(super::control::status_of(errno))); }
            call.socket.with(|inner| inner.st.sndbuf = value);
            call.reply(STATUS_SUCCESS, 0, &[], false)
        }
        IOCTL_AFD_WINE_SET_SO_RCVTIMEO | IOCTL_AFD_WINE_SET_SO_SNDTIMEO => {
            let Some(value) = int_in() else { return Some(status(STATUS_BUFFER_TOO_SMALL)) };
            call.socket.with(|inner| if code == IOCTL_AFD_WINE_SET_SO_RCVTIMEO { inner.st.rcvtimeo = value } else { inner.st.sndtimeo = value });
            call.reply(STATUS_SUCCESS, 0, &[], false)
        }
        IOCTL_AFD_WINE_SET_SO_REUSEADDR => {
            let Some(reuse) = int_in() else { return Some(status(STATUS_BUFFER_TOO_SMALL)) };
            let (exclusive, tcp) = call.socket.with(|inner| (inner.st.exclusiveaddruse, inner.st.is_tcp()));
            if reuse != 0 && exclusive { return Some(status(STATUS_INVALID_PARAMETER)); }
            // TCP sockets always reuse on the host; the server decides conflicts.
            if !tcp {
                let errno = native::set_int(&file, SOL_SOCKET, net::sock_opts::sol_socket::SO_REUSEADDR, reuse as i32);
                if errno != 0 { return Some(status(super::control::status_of(errno))); }
            }
            call.socket.with(|inner| inner.st.reuseaddr = reuse != 0);
            call.reply(STATUS_SUCCESS, 0, &[], false)
        }
        IOCTL_AFD_WINE_SET_SO_EXCLUSIVEADDRUSE => {
            let Some(exclusive) = int_in() else { return Some(status(STATUS_BUFFER_TOO_SMALL)) };
            if exclusive != 0 && call.socket.with(|inner| inner.st.reuseaddr) { return Some(status(STATUS_INVALID_PARAMETER)); }
            call.socket.with(|inner| inner.st.exclusiveaddruse = exclusive != 0);
            call.reply(STATUS_SUCCESS, 0, &[], false)
        }
        _ => return None,
    })
}

/// Read a host option straight into the caller's output buffer. The
/// status block's information word carries the length in and out: it is
/// the call's own output, written in full when the call reports. # C: O(1)
fn pass_get(call: &Call, file: &vfs::FileRef, level: u64, name: u64) -> u64 {
    if call.report.io_status == 0 { return status(STATUS_ACCESS_VIOLATION); }
    let len_word = call.report.io_status + 8;
    if uaccess::put_user_u64(len_word, call.out_len as u64).is_err() { return status(STATUS_ACCESS_VIOLATION); }
    let rv = crate::s055_getsockopt::getsockopt_file(0, file.clone(), level, name, call.output, len_word);
    if rv < 0 { return status(client_ntstatus((-rv) as i32)); }
    let len = uaccess::get_user_u32(len_word).unwrap_or(0);
    report(call, STATUS_SUCCESS, u64::from(len))
}

/// Write a host option straight from the caller's input buffer. # C: O(1)
fn pass_set(call: &Call, file: &vfs::FileRef, level: u64, name: u64) -> u64 {
    let rv = crate::s054_setsockopt::setsockopt_file(0, file.clone(), level, name, call.in_ptr, call.input.len() as i32);
    if rv < 0 { return status(client_ntstatus((-rv) as i32)); }
    if call.report.io_status != 0 { let _ = uaccess::put_user_u64(call.report.io_status, u64::from(STATUS_SUCCESS)); }
    status(STATUS_SUCCESS)
}

/// `SIO_KEEPALIVE_VALS`: keepalive on or off, and its time and interval
/// rounded to whole seconds (at least one). # C: O(1)
fn keepalive(call: &Call, file: &vfs::FileRef) -> u64 {
    let Some((on, time_ms, interval_ms)) = keepalive_vals(&call.input) else { return status(STATUS_BUFFER_TOO_SMALL) };
    if native::set_int(file, SOL_SOCKET, net::sock_opts::sol_socket::SO_KEEPALIVE, i32::from(on)) != 0 { return status(STATUS_INVALID_PARAMETER); }
    if on {
        let idle = ((time_ms.saturating_add(MS_PER_S / 2)) / MS_PER_S).max(1) as i32;
        if native::set_int(file, IPPROTO_TCP, net::sock_opts::sol_tcp::TCP_KEEPIDLE, idle) != 0 { return status(STATUS_INVALID_PARAMETER); }
        let interval = ((interval_ms.saturating_add(MS_PER_S / 2)) / MS_PER_S).max(1) as i32;
        if native::set_int(file, IPPROTO_TCP, net::sock_opts::sol_tcp::TCP_KEEPINTVL, interval) != 0 { return status(STATUS_INVALID_PARAMETER); }
    }
    call.reply(STATUS_SUCCESS, 0, &[], false)
}

/// `SIO_GET_INTERFACE_LIST`: one record per IPv4 address of the socket's
/// network namespace; too small an output is reported through the
/// completion. # C: O(N_addrs)
fn interface_list(call: &Call, file: &vfs::FileRef) -> u64 {
    use net::netdev::iff::{IFF_BROADCAST, IFF_LOOPBACK, IFF_MULTICAST, IFF_POINTOPOINT, IFF_UP};
    let Some(sock) = native::inet(file) else { return status(STATUS_INVALID_HANDLE) };
    let rows = net::iface_addr::snapshot_ns(sock.net_ns());
    let mut out = Vec::with_capacity(rows.len() * INTERFACE_INFO_BYTES);
    for row in &rows {
        let flags = net::sock::stack().ifaces.iface_flags(row.iface).unwrap_or(0);
        let mut ws = 0;
        for (host, win) in [(IFF_BROADCAST, WS_IFF_BROADCAST), (IFF_LOOPBACK, WS_IFF_LOOPBACK), (IFF_MULTICAST, WS_IFF_MULTICAST),
                            (IFF_POINTOPOINT, WS_IFF_POINTTOPOINT), (IFF_UP, WS_IFF_UP)] {
            if flags & host != 0 { ws |= win; }
        }
        out.extend_from_slice(&interface_info(ws, row.addr.octets(), row.mask.to_be_bytes()));
    }
    if call.out_len < out.len() { call.reply(STATUS_BUFFER_TOO_SMALL, 0, &[], true); return status(STATUS_PENDING); }
    call.reply(STATUS_SUCCESS, out.len() as u64, &out, false);
    status(STATUS_PENDING)
}
