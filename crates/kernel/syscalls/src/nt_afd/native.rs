//! Host socket operations a Windows socket performs on the open description
//! it wraps. Every operation is nonblocking (the description is created
//! `O_NONBLOCK`); waiting is the socket server's job. Errors are positive
//! host errnos, as the server's decisions consume them.

use alloc::{sync::Arc, vec::Vec};
use net::sock::InetSocket;
use net::sock_opts::sol_socket::get::Value;
use syscall::errno::Errno;
use super::abi::UnixAddr;
use super::abi_addr::SOCKADDR_IN6_BYTES;

fn errno_of(rv: i64) -> i32 { if rv < 0 { (-rv) as i32 } else { 0 } }
fn e(errno: Errno) -> i32 { errno as i32 }

/// The internet socket behind `file`. # C: O(1)
pub(super) fn inet(file: &vfs::FileRef) -> Option<Arc<InetSocket>> { crate::net_common::inode_as_inet_socket(file.inode()) }

/// Create a nonblocking host socket for `task`. # C: O(1)
pub(super) fn create(task: &sched::Task, family: u32, ty: u32, proto: u32) -> Result<vfs::FileRef, i32> {
    crate::s041_socket::create_socket_file(task, family, ty | net::socket_args::SOCK_NONBLOCK, proto)
        .map(|(file, _)| file).map_err(errno_of)
}

/// Host readiness of `file`. # C: O(1)
pub(super) fn poll(file: &vfs::FileRef) -> u32 { file.poll() }

/// Take the socket's pending error (`SO_ERROR`). # C: O(1)
pub(super) fn take_error(file: &vfs::FileRef) -> i32 { inet(file).map_or(0, |sock| sock.take_reported_error()) }

/// One-byte peek: bytes available (0 at end of stream) or the errno. # C: O(1)
pub(super) fn peek_one(file: &vfs::FileRef) -> Result<usize, i32> {
    let sock = inet(file).ok_or(e(Errno::Enotsock))?;
    match net::sock::recvfrom_opts(&sock, 1, net::sock::RecvOptions { peek: true }) {
        Ok(rcv) => Ok(rcv.payload.len()),
        Err(error) => Err(errno_of(crate::net_errno::errno_from_neterr(error))),
    }
}

fn storage(addr: &UnixAddr) -> Option<net::SockaddrStorage> { net::SockaddrStorage::from_bytes(addr.as_bytes()) }

/// `bind(2)` past the user copy. # C: O(1)
pub(super) fn bind(file: &vfs::FileRef, addr: &UnixAddr) -> i32 {
    let Some(storage) = storage(addr) else { return e(Errno::Einval) };
    errno_of(crate::s049_bind::bind_file(file.clone(), storage, addr.len))
}

/// `connect(2)` past the user copy; `EINPROGRESS` while a stream connects. # C: O(1)
pub(super) fn connect(file: &vfs::FileRef, addr: &UnixAddr) -> i32 {
    let Some(storage) = storage(addr) else { return e(Errno::Einval) };
    errno_of(crate::s042_connect::connect_file(file.clone(), storage, addr.len))
}

/// `listen(2)`. # C: O(1)
pub(super) fn listen(file: &vfs::FileRef, backlog: i32) -> i32 {
    let Some(sock) = inet(file) else { return e(Errno::Enotsock) };
    match net::sock::listen(&sock, backlog) {
        Ok(()) => { net::bind_file(file, &sock); 0 }
        Err(error) => errno_of(crate::net_errno::errno_from_neterr(error)),
    }
}

/// One accept that never waits, owned by `task`. # C: O(1)
pub(super) fn accept(task: &sched::Task, file: &vfs::FileRef) -> Result<vfs::FileRef, i32> {
    crate::s043_accept::accept_file_nonblock(task, file).map_err(errno_of)
}

/// `shutdown(2)` with host direction `how`. # C: O(1)
pub(super) fn shutdown(file: &vfs::FileRef, how: u32) -> i32 {
    let Some(sock) = inet(file) else { return e(Errno::Enotsock) };
    match net::sock::shutdown_raw(&sock, how) { Ok(()) => 0, Err(error) => errno_of(crate::net_errno::errno_from_neterr(error)) }
}

fn unix_addr(bytes: &[u8]) -> UnixAddr {
    let mut out = UnixAddr { bytes: [0; SOCKADDR_IN6_BYTES], len: bytes.len().min(SOCKADDR_IN6_BYTES) };
    out.bytes[..out.len].copy_from_slice(&bytes[..out.len]);
    out
}

/// `getsockname(2)`. # C: O(1)
pub(super) fn sockname(file: &vfs::FileRef) -> Result<UnixAddr, i32> {
    let sock = inet(file).ok_or(e(Errno::Enotsock))?;
    net::sock_opts::check_socket_name_query(&sock).map_err(|error| errno_of(crate::net_errno::errno_from_neterr(error)))?;
    Ok(unix_addr(crate::sock_name::local_sockaddr(&sock).as_bytes()))
}

/// `getpeername(2)`. # C: O(1)
pub(super) fn peername(file: &vfs::FileRef) -> Result<UnixAddr, i32> {
    let sock = inet(file).ok_or(e(Errno::Enotsock))?;
    crate::sock_name::peer_sockaddr(&sock).map(|sa| unix_addr(sa.as_bytes())).map_err(|error| error as i32)
}

/// One received message: payload, its untruncated length, the source
/// address and the ancillary data the Windows caller can be given.
pub(super) struct Received { pub data: Vec<u8>, pub full_len: usize, pub from: Option<UnixAddr>, pub meta: RecvMeta }

/// Ancillary receive data, present only when the socket asked for it.
#[derive(Copy, Clone, Debug, Default)]
pub(super) struct RecvMeta { pub pktinfo: Option<([u8; 4], u32)>, pub pktinfo6: Option<([u8; 16], u32)>,
                             pub ttl: Option<u8>, pub tos: Option<u8>, pub hoplimit: Option<u8>, pub tclass: Option<u8> }

/// One nonblocking receive of at most `cap` bytes. # C: O(cap)
pub(super) fn recv(file: &vfs::FileRef, cap: usize, peek: bool, oob: bool) -> Result<Received, i32> {
    use core::sync::atomic::Ordering;
    let sock = inet(file).ok_or(e(Errno::Enotsock))?;
    let flags = (if peek { net::uapi::MSG_PEEK } else { 0 }) | (if oob { net::uapi::MSG_OOB } else { 0 }) | net::uapi::MSG_DONTWAIT;
    net::socket_security::recvmsg(net::socket_security::inet(&sock), flags)
        .map_err(|error| errno_of(crate::net_errno::errno_from_neterr(error)))?;
    if oob {
        let entry = match &*sock.kind.lock() { net::sock::SockKind::TcpConn(entry) => entry.clone(), _ => return Err(e(Errno::Einval)) };
        net::sock::drain_loopback();
        let mut byte = Vec::new();
        match net::sock::stack().tcp_recv_urgent(&entry, peek, |b: &[u8]| { byte.extend_from_slice(b); Ok::<(), i64>(()) }) {
            Ok(Some(_)) => return Ok(Received { full_len: byte.len(), data: byte, from: None, meta: RecvMeta::default() }),
            Ok(None) => {
                let pending = sock.take_pending_recv_error();
                return Err(if pending != 0 { pending } else { e(Errno::Eagain) });
            }
            Err(rv) => return Err(errno_of(rv)),
        }
    }
    let rcv = match net::sock::recvfrom_opts(&sock, cap, net::sock::RecvOptions { peek }) {
        Ok(rcv) => rcv,
        Err(net::NetError::Eagain) => {
            let pending = sock.take_pending_recv_error();
            return Err(if pending != 0 { pending } else { e(Errno::Eagain) });
        }
        Err(error) => return Err(errno_of(crate::net_errno::errno_from_neterr(error))),
    };
    let from = if let Some((ip, port, scope)) = rcv.peer6 {
        Some(unix_addr(crate::net_sockaddr::encoded_sockaddr_in6(ip.0, port.to_be(), scope, 0).as_bytes()))
    } else if let Some((ip, port)) = rcv.peer {
        Some(unix_addr(crate::net_sockaddr::encoded_sockaddr_for_socket(&sock, ip, port, 0).as_bytes()))
    } else { None };
    let opts = &sock.opts;
    let meta = RecvMeta {
        pktinfo: rcv.pktinfo.filter(|_| opts.ip_pktinfo.load(Ordering::Acquire) != 0).map(|(ip, iface)| (ip.octets(), iface.0)),
        pktinfo6: rcv.pktinfo6.filter(|_| opts.ipv6_recvpktinfo.load(Ordering::Acquire) != 0).map(|(ip, iface)| (ip.0, iface.0)),
        ttl: rcv.ttl.filter(|_| opts.ip_recvttl.load(Ordering::Acquire) != 0),
        tos: rcv.tos.filter(|_| opts.ip.flag(net::sock_opts::sol_ip::flag::RECVTOS)),
        hoplimit: rcv.hoplimit.filter(|_| opts.ipv6_recvhoplimit.load(Ordering::Acquire) != 0),
        tclass: rcv.tclass.filter(|_| opts.ipv6_recvtclass.load(Ordering::Acquire) != 0),
    };
    if rcv.full_len != 0 || from.is_some() { sock.note_receive_now(); }
    Ok(Received { full_len: rcv.full_len, data: rcv.payload, from, meta })
}

/// One nonblocking send of `data` by `task`, to `dest` when given. # C: O(data)
pub(super) fn send(task: &sched::Task, file: &vfs::FileRef, data: &[u8], dest: Option<&UnixAddr>, oob: bool) -> Result<usize, i32> {
    let ctx = socket::SendContext::new(task);
    let message = socket::Message { payload: data.to_vec(), payload_faulted: false, requested_len: data.len(),
        control: Vec::new(), name: dest.map(|addr| addr.as_bytes().to_vec()) };
    let flags = (net::uapi::MSG_DONTWAIT | if oob { net::uapi::MSG_OOB } else { 0 }) as u32;
    socket::send(&ctx, file.clone(), message, flags).map(|outcome| outcome.bytes).map_err(|error| error.errno())
}

/// Write an `int` option from the kernel. # C: O(1)
pub(super) fn set_int(file: &vfs::FileRef, level: u64, name: u64, value: i32) -> i32 {
    errno_of(crate::s054_setsockopt::setsockopt_kernel(file, level, name, crate::s054_setsockopt::KernelOpt::Int(value)))
}

/// Write `SO_LINGER` from the kernel. # C: O(1)
pub(super) fn set_linger(file: &vfs::FileRef, on: i32, seconds: i32) -> i32 {
    errno_of(crate::s054_setsockopt::setsockopt_kernel(file, net::uapi::SOL_SOCKET, net::sock_opts::sol_socket::SO_LINGER,
        crate::s054_setsockopt::KernelOpt::Linger { on, seconds }))
}

/// Read one SOL_SOCKET option for the kernel. # C: O(1)
pub(super) fn sol_value(file: &vfs::FileRef, name: u64) -> Result<Value, i32> {
    let sock = inet(file).ok_or(e(Errno::Enotsock))?;
    crate::s055_getsockopt::sol_socket::kernel_value(&sock, name).map_err(errno_of)
}

/// A SOL_SOCKET `int` option. # C: O(1)
pub(super) fn sol_int(file: &vfs::FileRef, name: u64) -> Result<i32, i32> {
    match sol_value(file, name)? { Value::Int(v) => Ok(v), _ => Err(e(Errno::Einval)) }
}

/// Host socket type (`SO_TYPE`); 0 when it cannot be read. # C: O(1)
pub(super) fn sock_type(file: &vfs::FileRef) -> u32 { sol_int(file, net::uapi::SO_TYPE).map_or(0, |v| v as u32) }

/// Whether urgent data is delivered inline (`SO_OOBINLINE`). # C: O(1)
pub(super) fn oobinline(file: &vfs::FileRef) -> bool { sol_int(file, net::uapi::SO_OOBINLINE).is_ok_and(|v| v != 0) }

/// Whether the socket listens (`SO_ACCEPTCONN`). # C: O(1)
pub(super) fn listening(file: &vfs::FileRef) -> bool { sol_int(file, net::uapi::SO_ACCEPTCONN).is_ok_and(|v| v != 0) }

/// Bytes queued for reading (`FIONREAD`). # C: O(1)
pub(super) fn bytes_readable(file: &vfs::FileRef) -> Result<i32, i32> {
    let value = file.f_op().ioctl_int(file, vfs::IoctlIntCmd::Fionread).map_err(|error| errno_of(crate::namei_common::errno_from_vfs(error)))?;
    Ok(value as i32)
}

/// Whether the read position is at the urgent mark (`SIOCATMARK`). # C: O(1)
pub(super) fn at_mark(file: &vfs::FileRef) -> Result<bool, i32> {
    let value = file.f_op().ioctl_int(file, vfs::IoctlIntCmd::Siocatmark).map_err(|error| errno_of(crate::namei_common::errno_from_vfs(error)))?;
    Ok(value != 0)
}

/// `IP_MTU_DISCOVER` (IPv4) of the socket. # C: O(1)
pub(super) fn mtu_discover(file: &vfs::FileRef) -> Result<i32, i32> {
    let sock = inet(file).ok_or(e(Errno::Enotsock))?;
    Ok(sock.opts.ip_mtu_discover.load(core::sync::atomic::Ordering::Acquire))
}
