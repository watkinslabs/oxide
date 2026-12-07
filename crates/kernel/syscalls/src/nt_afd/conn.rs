//! Socket creation, naming and connection: create, bind, listen, connect,
//! accept, accept-into, shutdown and the two name queries, as the object
//! server decides them over the wrapped host socket.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use net::socket_args::{AF_INET, AF_INET6, SOCK_DGRAM, SOCK_RAW};
use sched::nt_object::socket::bound::{self, BoundAddr};
use sched::nt_object::socket::uapi::*;
use sched::nt_object::socket::{Attempt, Conn, NtSocket, Queue, SockAsync, WinAddr};
use sched::nt_object::{NtHandle, NtObject};
use syscall::errno::Errno;
use super::abi::*;
use super::abi_opt::{IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP, SOL_SOCKET};
use super::control::{reselect, status_of};
use super::issue::{Call, Reporter};
use super::native;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
/// SYN retransmissions a Windows TCP connect makes before it gives up.
const TCP_SYN_RETRIES: i32 = 4;

fn e(errno: Errno) -> i32 { errno as i32 }
fn status(raw: u32) -> u64 { u64::from(raw) }

/// The socket object `raw` names in `cur`'s table, with `access`. # C: O(1)
pub(super) fn socket_object(cur: &sched::Task, raw: u64, access: u32) -> Result<Arc<NtObject>, u32> {
    let table = cur.thread_group.nt_handles();
    let handle = NtHandle::from_raw(u32::try_from(raw).map_err(|_| STATUS_INVALID_HANDLE)?);
    let object = table.get_checked(handle, None, access).map_err(|error| error.status())?;
    if object.socket().is_none() { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
    Ok(object)
}

pub(super) fn win_addr(unix: &UnixAddr) -> WinAddr { WinAddr::from_bytes(&unix_to_win(unix.as_bytes(), SOCKADDR_IN6_BYTES).unwrap_or_default()) }

/// Record `file`'s local and peer names on `socket`. # C: O(1)
pub(super) fn record_names(socket: &NtSocket, file: &vfs::FileRef) {
    let local = native::sockname(file).ok().map(|addr| win_addr(&addr));
    let peer = native::peername(file).ok().map(|addr| win_addr(&addr));
    socket.with(|inner| {
        if let Some(local) = local { inner.st.addr = local; }
        if let Some(peer) = peer { inner.st.peer_addr = peer; }
    });
}

/// Install `file` as `socket`'s host socket and watch it. # C: O(1)
pub(super) fn install(socket: &Arc<NtSocket>, file: vfs::FileRef) {
    super::pump::watch(socket, &file);
    socket.set_native(file);
}

/// `IOCTL_AFD_WINE_CREATE`: create the host socket and apply the Windows
/// defaults. # C: O(1)
pub(super) fn create(call: &Call) -> u64 {
    let Some(params) = CreateParams::parse(&call.input) else { return status(STATUS_INVALID_PARAMETER) };
    let (family, ty, proto) = match plan_create(params.family, params.ty, params.protocol) { Ok(plan) => plan, Err(st) => return status(st) };
    let file = match native::create(call.cur, family, ty, proto) {
        Ok(file) => file,
        Err(errno) if errno == e(Errno::Eperm) && ty == SOCK_RAW
            && ((family == AF_INET && proto == net::socket_args::IPPROTO_ICMP) || (family == AF_INET6 && proto == net::socket_args::IPPROTO_ICMPV6)) => {
            // Without raw-socket privilege an ICMP socket is a ping socket.
            match native::create(call.cur, family, SOCK_DGRAM, proto) {
                Ok(file) => {
                    if family == AF_INET6 { native::set_int(&file, IPPROTO_IPV6, net::sock_opts::sol_ipv6::uapi::IPV6_RECVPKTINFO, 1); }
                    else {
                        for name in [net::sock_opts::sol_ip::uapi::IP_RECVTTL, net::sock_opts::sol_ip::uapi::IP_RECVTOS, net::sock_opts::sol_ip::uapi::IP_PKTINFO] {
                            native::set_int(&file, IPPROTO_IP, name, 1);
                        }
                    }
                    file
                }
                Err(errno) => return status(create_failure(errno)),
            }
        }
        Err(errno) => return status(create_failure(errno)),
    };
    // Datagram and raw sockets do not set don't-fragment; streams do.
    let pmtu = if ty == net::socket_args::SOCK_STREAM { net::sock_opts::sol_ip::uapi::IP_PMTUDISC_DO } else { net::sock_opts::sol_ip::uapi::IP_PMTUDISC_DONT };
    if family == AF_INET6 {
        native::set_int(&file, IPPROTO_IPV6, net::sock_opts::sol_ipv6::uapi::IPV6_MTU_DISCOVER, pmtu);
        native::set_int(&file, IPPROTO_IPV6, net::sock_opts::sol_ipv6::uapi::IPV6_V6ONLY, 1);
    } else if family == AF_INET {
        native::set_int(&file, IPPROTO_IP, net::sock_opts::sol_ip::uapi::IP_MTU_DISCOVER, pmtu);
    }
    let mut rcvbuf = native::sol_int(&file, net::sock_opts::sol_socket::SO_RCVBUF).unwrap_or(0);
    if (rcvbuf as u32) < MIN_RCVBUF {
        rcvbuf = MIN_RCVBUF as i32;
        native::set_int(&file, SOL_SOCKET, net::sock_opts::sol_socket::SO_RCVBUF, rcvbuf);
    }
    let sndbuf = native::sol_int(&file, net::sock_opts::sol_socket::SO_SNDBUF).unwrap_or(0);
    let tcp = ty == net::socket_args::SOCK_STREAM && (family == AF_INET || family == AF_INET6);
    if tcp {
        native::set_int(&file, SOL_SOCKET, net::sock_opts::sol_socket::SO_REUSEADDR, 1);
        native::set_int(&file, IPPROTO_TCP, net::sock_opts::sol_tcp::TCP_SYNCNT, TCP_SYN_RETRIES);
    }
    call.socket.with(|inner| {
        let st = &mut inner.st;
        st.conn = if params.ty == i32::from(WS_SOCK_STREAM) { Conn::Unconnected } else { Conn::Connectionless };
        st.proto = params.protocol as u16;
        st.ty = params.ty as u16;
        st.family = params.family as u16;
        st.rcvbuf = rcvbuf as u32;
        st.sndbuf = sndbuf as u32;
    });
    install(&call.socket, file);
    call.reply(STATUS_SUCCESS, 0, &[], false)
}

fn bound_key(addr: &UnixAddr) -> Option<BoundAddr> {
    let mut key = BoundAddr { v6: false, port: addr.port(), addr: [0; 16] };
    match u32::from(addr.family()) {
        AF_INET => key.addr[..4].copy_from_slice(&addr.bytes[4..8]),
        AF_INET6 => { key.v6 = true; key.addr.copy_from_slice(&addr.bytes[8..24]); }
        _ => return None,
    }
    (key.port != 0).then_some(key)
}

/// `IOCTL_AFD_BIND`: the address record follows one `int`; the bound name
/// goes to the output when it fits. # C: O(N_bound)
pub(super) fn bind(call: &Call) -> u64 {
    let in_size = call.input.len();
    if in_size < 6 || call.out_len + 4 < in_size { return status(STATUS_INVALID_PARAMETER); }
    let (bound, tcp, reuse, exclusive) = call.socket.with(|inner| (inner.st.bound, inner.st.is_tcp(), inner.st.reuseaddr, inner.st.exclusiveaddruse));
    if bound { return status(STATUS_ADDRESS_ALREADY_ASSOCIATED); }
    let Some(unix) = win_to_unix(&call.input[4..]) else { return status(STATUS_INVALID_ADDRESS) };
    let target = bind_target(unix);
    let Some(file) = call.socket.native() else { return status(STATUS_INVALID_HANDLE) };
    // The request is pending from here: refusals are reported.
    let v6only = native::inet(&file).is_some_and(|sock| sock.opts.ipv6_v6only.load(Ordering::Acquire) != 0) || u32::from(unix.family()) != AF_INET6;
    let key = if tcp { bound_key(&target) } else { None };
    if let Some(key) = &key {
        if let Some(refused) = bound::check(key, exclusive, reuse, v6only) { return call.reply(refused, 0, &[], true); }
    }
    let errno = native::bind(&file, &target);
    if errno != 0 {
        let errno = if errno == e(Errno::Eaddrinuse) && reuse { e(Errno::Eacces) } else { errno };
        return call.reply(status_of(errno), 0, &[], true);
    }
    let mut name = native::sockname(&file).unwrap_or(target);
    // The magic loopback stays the name, not the any-address it bound.
    if let Some(original) = unix.inet4_addr() { name.set_inet4_addr(original); }
    let addr = win_addr(&name);
    call.socket.with(|inner| { inner.st.bound = true; inner.st.addr = addr; });
    if let Some(key) = &key {
        let mut actual = *key;
        actual.port = name.port();
        let held = bound::register(&actual, exclusive, reuse, v6only);
        call.socket.bound.lock().extend(held);
    }
    if call.out_len >= addr.len { call.reply(STATUS_SUCCESS, addr.len as u64, addr.as_bytes(), true) }
    else { call.reply(STATUS_SUCCESS, 0, &[], true) }
}

/// `IOCTL_AFD_LISTEN`. # C: O(1)
pub(super) fn listen(call: &Call) -> u64 {
    let Some(backlog) = listen_backlog(&call.input) else { return status(STATUS_INVALID_PARAMETER) };
    let (ty, bound) = call.socket.with(|inner| (inner.st.ty, inner.st.bound));
    if ty == WS_SOCK_DGRAM { return status(STATUS_NOT_SUPPORTED); }
    if !bound { return status(STATUS_INVALID_PARAMETER); }
    let Some(file) = call.socket.native() else { return status(STATUS_INVALID_HANDLE) };
    let errno = native::listen(&file, backlog);
    if errno != 0 { return status(status_of(errno)); }
    call.socket.with(|inner| inner.st.conn = Conn::Listening);
    reselect(&call.socket);
    call.reply(STATUS_SUCCESS, 0, &[], false)
}

/// `connect()` with the server's retries: once more after a reported
/// earlier failure, and once with broadcast allowed for a datagram
/// socket refused a broadcast destination. # C: O(1)
fn host_connect(file: &vfs::FileRef, addr: &UnixAddr, connectionless: bool) -> i32 {
    let mut errno = native::connect(file, addr);
    if errno == e(Errno::Econnaborted) { errno = native::connect(file, addr); }
    if errno == e(Errno::Eacces) && connectionless && u32::from(addr.family()) == AF_INET
        && native::sol_int(file, net::sock_opts::sol_socket::SO_BROADCAST).unwrap_or(1) == 0 {
        native::set_int(file, SOL_SOCKET, net::sock_opts::sol_socket::SO_BROADCAST, 1);
        errno = native::connect(file, addr);
        native::set_int(file, SOL_SOCKET, net::sock_opts::sol_socket::SO_BROADCAST, 0);
    }
    errno
}

/// `IOCTL_AFD_WINE_CONNECT`, plain or with data to send once connected. # Sleeps: may
pub(super) fn connect(call: &Call) -> u64 {
    let Some(params) = ConnectParams::parse(&call.input) else { return status(STATUS_BUFFER_TOO_SMALL) };
    let refusal = call.socket.with(|inner| {
        if !params.synchronous && !inner.st.bound { return Some(STATUS_INVALID_PARAMETER); }
        if inner.q.has(Queue::AcceptRecv) || inner.q.has(Queue::Connect) { return Some(STATUS_INVALID_PARAMETER); }
        match inner.st.conn {
            Conn::Listening => Some(STATUS_INVALID_PARAMETER),
            Conn::Connecting => Some(if params.synchronous { STATUS_ADDRESS_ALREADY_ASSOCIATED } else { STATUS_INVALID_PARAMETER }),
            Conn::Connected => Some(STATUS_CONNECTION_ACTIVE),
            Conn::Unconnected | Conn::Connectionless => None,
        }
    });
    if let Some(refused) = refusal { return status(refused); }
    let Some(unix) = win_to_unix(params.addr) else { return status(STATUS_INVALID_ADDRESS) };
    let target = connect_target(unix);
    let Some(file) = call.socket.native() else { return status(STATUS_INVALID_HANDLE) };
    let (connectionless, dgram) = call.socket.with(|inner| {
        if inner.st.conn == Conn::Unconnected { inner.st.reset_events(AFD_POLL_CONNECT_ERR); }
        (inner.st.conn == Conn::Connectionless, inner.st.ty == WS_SOCK_DGRAM)
    });
    let errno = host_connect(&file, &target, connectionless);
    if errno != 0 && errno != e(Errno::Einprogress) { return status(status_of(errno)); }
    let local = native::sockname(&file).ok();
    let send = params.data.to_vec();
    let now = timekeeper::monotonic_ns();
    let wait = call.socket.with(|inner| {
        let st = &mut inner.st;
        if let Some(local) = &local { st.addr = win_addr(local); }
        st.peer_addr = win_addr(&target);
        st.bound = true;
        if errno == 0 {
            if !dgram { st.conn = Conn::Connected; st.connect_time_ns = now; }
            if send.is_empty() { return false; }
        }
        if !dgram { st.conn = Conn::Connecting; }
        true
    });
    if !wait { reselect(&call.socket); return call.reply(STATUS_SUCCESS, 0, &[], false); }
    if params.synchronous && call.socket.with(|inner| inner.st.nonblocking) {
        reselect(&call.socket);
        return status(STATUS_DEVICE_NOT_READY);
    }
    let task = sched::registry::lookup(call.cur.tid);
    call.hold(Queue::Connect, 0, 0, |reporter| Box::new(ConnectOp { reporter: Some(reporter), task, data: send, sent: 0 }))
}

/// A connect waiting for writability, then sending its data.
struct ConnectOp { reporter: Option<Reporter>, task: Option<Arc<sched::Task>>, data: Vec<u8>, sent: usize }

impl SockAsync for ConnectOp {
    fn attempt(&mut self, socket: &Arc<NtSocket>) -> Attempt {
        if self.data.is_empty() { return Attempt::Done { status: STATUS_SUCCESS, info: 0 }; }
        let (Some(file), Some(task)) = (socket.native(), self.task.as_ref()) else { return Attempt::Done { status: STATUS_INVALID_HANDLE, info: 0 } };
        match native::send(task, &file, &self.data[self.sent..], None, false) {
            Ok(n) => {
                self.sent += n;
                if self.sent == self.data.len() { Attempt::Done { status: STATUS_SUCCESS, info: self.data.len() as u64 } } else { Attempt::Pending }
            }
            Err(errno) if errno == e(Errno::Eagain) => Attempt::Pending,
            Err(errno) => Attempt::Done { status: status_of(errno), info: 0 },
        }
    }
    fn finish(mut self: Box<Self>, status: u32, info: u64) {
        if let Some(reporter) = self.reporter.take() { reporter.done(status, info, &[]); }
    }
}

/// Accept one connection on `listener` (or hand out its deferred socket)
/// as a new socket object of `table`'s process. # C: O(1)
fn accept_socket(listener: &Arc<NtSocket>, task: &sched::Task, table: &sched::nt_object::NtHandleTable, options: u32) -> Result<Arc<NtObject>, u32> {
    if let Some(deferred) = listener.deferred.lock().take() {
        listener.with(|inner| inner.st.reset_events(AFD_POLL_ACCEPT));
        return Ok(deferred);
    }
    let file = listener.native().ok_or(STATUS_INVALID_HANDLE)?;
    let accepted = native::accept(task, &file).map_err(status_of)?;
    let object = table.new_socket(options);
    let Some(socket) = object.socket().cloned() else { return Err(STATUS_NO_MEMORY) };
    let now = timekeeper::monotonic_ns();
    let (event, copied) = listener.with(|inner| {
        let st = &inner.st;
        (st.event.clone(), (st.nonblocking, st.mask, st.proto, st.ty, st.family, st.window, st.message, st.reuseaddr,
            st.exclusiveaddruse, st.sndbuf, st.rcvbuf, st.sndtimeo, st.rcvtimeo))
    });
    socket.with(|inner| {
        let st = &mut inner.st;
        (st.nonblocking, st.mask, st.proto, st.ty, st.family, st.window, st.message, st.reuseaddr,
            st.exclusiveaddruse, st.sndbuf, st.rcvbuf, st.sndtimeo, st.rcvtimeo) = copied;
        st.conn = Conn::Connected;
        st.bound = true;
        st.connect_time_ns = now;
        st.event = event;
    });
    record_names(&socket, &accepted);
    install(&socket, accepted);
    listener.with(|inner| inner.st.reset_events(AFD_POLL_ACCEPT));
    Ok(object)
}

/// Insert an accepted socket into the caller's table; its handle is its
/// message-select parameter. # C: O(1)
fn publish(table: &sched::nt_object::NtHandleTable, object: Arc<NtObject>) -> Result<u32, u32> {
    let socket = object.socket().cloned();
    let handle = table.insert(object, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE).ok_or(STATUS_NO_MEMORY)?;
    if let Some(socket) = socket {
        socket.with(|inner| inner.st.wparam = u64::from(handle.raw()));
        reselect(&socket);
    }
    Ok(handle.raw())
}

/// `IOCTL_AFD_WINE_ACCEPT`: the accepted socket's handle. # Sleeps: may
pub(super) fn accept(call: &Call) -> u64 {
    if call.out_len != 4 { return status(STATUS_BUFFER_TOO_SMALL); }
    let options = call.object.file_info().map_or(0, |info| info.options);
    let table = call.cur.thread_group.nt_handles();
    match accept_socket(&call.socket, call.cur, table, options) {
        Ok(object) => {
            reselect(&call.socket);
            match publish(table, object) {
                Ok(handle) => call.reply(STATUS_SUCCESS, 4, &handle.to_le_bytes(), false),
                Err(st) => status(st),
            }
        }
        Err(st) if st != STATUS_DEVICE_NOT_READY => status(st),
        Err(st) if call.socket.with(|inner| inner.st.nonblocking) => status(st),
        Err(_) => {
            let group = Arc::clone(&call.cur.thread_group);
            let task = sched::registry::lookup(call.cur.tid);
            call.hold(Queue::Accept, 0, 0, |reporter| Box::new(AcceptOp { reporter: Some(reporter), group, task, options, handle: None }))
        }
    }
}

/// An accept waiting for a connection.
struct AcceptOp { reporter: Option<Reporter>, group: Arc<sched::thread_group::ThreadGroup>, task: Option<Arc<sched::Task>>, options: u32, handle: Option<u32> }

impl SockAsync for AcceptOp {
    fn attempt(&mut self, socket: &Arc<NtSocket>) -> Attempt {
        let Some(task) = self.task.as_ref() else { return Attempt::Done { status: STATUS_CANCELLED, info: 0 } };
        let table = self.group.nt_handles();
        match accept_socket(socket, task, table, self.options) {
            Ok(object) => match publish(table, object) {
                Ok(handle) => { self.handle = Some(handle); Attempt::Done { status: STATUS_SUCCESS, info: 0 } }
                Err(st) => Attempt::Done { status: st, info: 0 },
            },
            Err(STATUS_DEVICE_NOT_READY) => Attempt::Pending,
            Err(st) => Attempt::Done { status: st, info: 0 },
        }
    }
    fn finish(mut self: Box<Self>, status: u32, info: u64) {
        let handle = self.handle.map(u32::to_le_bytes);
        if let Some(reporter) = self.reporter.take() { reporter.done(status, info, handle.as_ref().map_or(&[][..], |bytes| &bytes[..])); }
    }
}

pub(super) use super::conn_into::{accept_into, defer, peername, shutdown, sockname};
