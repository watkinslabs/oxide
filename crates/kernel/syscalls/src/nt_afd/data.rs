//! Receive and send on a socket: from `IOCTL_AFD_RECV`/`_WINE_RECVMSG`/
//! `_WINE_SENDMSG` and from file reads and writes of a socket handle. The
//! server first decides whether the transfer may run now; a transfer that
//! cannot is held until the socket is ready, with the socket's timeout.

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use sched::nt_object::socket::uapi::*;
use sched::nt_object::socket::{Attempt, NtSocket, Queue, SockAsync};
use syscall::errno::Errno;
use vfs::{POLL_IN, POLL_OUT, POLL_PRI};
use super::abi::*;
use sched::nt_object::socket::status::client_ntstatus as status_of;
use super::issue::{is_error, Call, Reporter};
use super::native;

const NS_PER_MS: u64 = 1_000_000;
/// Largest receive or send one request moves.
const MAX_TRANSFER: usize = 64 * 1024 * 1024;
fn status(raw: u32) -> u64 { u64::from(raw) }
fn eagain(errno: i32) -> bool { errno == Errno::Eagain as i32 }

/// Where a receive's results go in the caller's memory.
#[derive(Clone)]
pub(super) struct RecvDest {
    pub iov: Vec<WsaBuf>,
    pub peek: bool,
    pub oob: bool,
    /// Source-address buffer and its in/out length word.
    pub addr: u64,
    pub addr_len_ptr: u64,
    pub addr_len: i32,
    /// `WSABUF` describing the ancillary-data buffer, and the flags word.
    pub control: u64,
    pub ws_flags: u64,
}

impl RecvDest {
    fn capacity(&self) -> usize { self.iov.iter().map(|b| b.len as usize).sum::<usize>().min(MAX_TRANSFER) }
}

fn read_wsabufs(ptr: u64, count: u32) -> Option<Vec<WsaBuf>> {
    let count = count as usize;
    let mut raw = vec![0u8; count.checked_mul(WSABUF_BYTES)?];
    if !raw.is_empty() && uaccess::copy_from_user(&mut raw, ptr).is_err() { return None; }
    wsabufs(&raw, count)
}

fn read_u32(ptr: u64) -> Option<u32> { uaccess::get_user_u32(ptr).ok() }

/// Encode one Windows ancillary record (`WSACMSGHDR`, 8-byte aligned). # C: O(len)
fn push_cmsg(out: &mut Vec<u8>, level: i32, ty: i32, data: &[u8]) {
    const ALIGN: usize = 8;
    out.extend_from_slice(&((16 + data.len()) as u64).to_le_bytes());
    out.extend_from_slice(&level.to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % ALIGN != 0 { out.push(0); }
}

const WS_IP_TOS: i32 = 3;
const WS_IP_TTL: i32 = 4;
const WS_IP_PKTINFO: i32 = 19;
const WS_IPV6_PKTINFO: i32 = 19;
const WS_IPV6_HOPLIMIT: i32 = 21;
const WS_IPV6_TCLASS: i32 = 39;

fn control_bytes(meta: &native::RecvMeta) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some((addr, index)) = meta.pktinfo {
        let mut data = [0u8; 8];
        data[..4].copy_from_slice(&addr);
        data[4..].copy_from_slice(&index.to_le_bytes());
        push_cmsg(&mut out, WS_IPPROTO_IP, WS_IP_PKTINFO, &data);
    }
    if let Some(tos) = meta.tos { push_cmsg(&mut out, WS_IPPROTO_IP, WS_IP_TOS, &i32::from(tos).to_le_bytes()); }
    if let Some(ttl) = meta.ttl { push_cmsg(&mut out, WS_IPPROTO_IP, WS_IP_TTL, &i32::from(ttl).to_le_bytes()); }
    if let Some(hops) = meta.hoplimit { push_cmsg(&mut out, WS_IPPROTO_IPV6, WS_IPV6_HOPLIMIT, &i32::from(hops).to_le_bytes()); }
    if let Some((addr, index)) = meta.pktinfo6 {
        let mut data = [0u8; 20];
        data[..16].copy_from_slice(&addr);
        data[16..].copy_from_slice(&index.to_le_bytes());
        push_cmsg(&mut out, WS_IPPROTO_IPV6, WS_IPV6_PKTINFO, &data);
    }
    if let Some(class) = meta.tclass { push_cmsg(&mut out, WS_IPPROTO_IPV6, WS_IPV6_TCLASS, &i32::from(class).to_le_bytes()); }
    out
}

/// One receive attempt; data, name and ancillary data are written through
/// `write`. `Err` carries a host errno. # Sleeps: may (user writes)
fn try_recv(file: &vfs::FileRef, dest: &RecvDest, write: &dyn Fn(u64, &[u8])) -> Result<(u32, u64), i32> {
    let rcv = native::recv(file, dest.capacity(), dest.peek, dest.oob)?;
    let mut status = if rcv.full_len > rcv.data.len() { STATUS_BUFFER_OVERFLOW } else { STATUS_SUCCESS };
    let mut at = 0usize;
    for buf in &dest.iov {
        if at == rcv.data.len() { break; }
        let take = (buf.len as usize).min(rcv.data.len() - at);
        write(buf.buf, &rcv.data[at..at + take]);
        at += take;
    }
    if dest.control != 0 {
        if let (Some(len), Some(buf)) = (read_u32(dest.control), uaccess::get_user_u64(dest.control + 8).ok()) {
            let bytes = control_bytes(&rcv.meta);
            if bytes.len() <= len as usize {
                if !bytes.is_empty() { write(buf, &bytes); }
                write(dest.control, &(bytes.len() as u32).to_le_bytes());
            } else {
                write(dest.control, &0u32.to_le_bytes());
                if dest.ws_flags != 0 { let flags = read_u32(dest.ws_flags).unwrap_or(0) | WS_MSG_CTRUNC; write(dest.ws_flags, &flags.to_le_bytes()); }
                status = STATUS_BUFFER_OVERFLOW;
            }
        }
    }
    if dest.addr != 0 && dest.addr_len_ptr != 0 {
        if let Some(from) = &rcv.from {
            let len = match unix_to_win(from.as_bytes(), dest.addr_len.max(0) as usize) {
                Some(name) => { write(dest.addr, &name); name.len() as i32 }
                None => -1,
            };
            write(dest.addr_len_ptr, &len.to_le_bytes());
        }
    }
    Ok((status, rcv.data.len() as u64))
}

/// Issue one receive. # Sleeps: may
pub(super) fn recv(call: &Call, dest: RecvDest, force_async: bool) -> u64 {
    let Some(file) = call.socket.native() else { return status(STATUS_INVALID_HANDLE) };
    if dest.oob && native::oobinline(&file) { return status(STATUS_INVALID_PARAMETER); }
    if dest.iov.iter().any(|b| b.len != 0 && !crate::nt_file_rw::writable(b.buf, b.len)) { return status(STATUS_ACCESS_VIOLATION); }
    let overlapped = !call.synchronous();
    let ready_event = if dest.oob && !native::oobinline(&file) { POLL_PRI } else { POLL_IN };
    let ready = native::poll(&file) & ready_event != 0;
    let (decision, nonblocking, timeout_ms) = call.socket.with(|inner| {
        let st = &mut inner.st;
        let timeout = if !force_async && !st.nonblocking && overlapped { st.rcvtimeo } else { 0 };
        let queued = inner.q.has(Queue::Read);
        let mut decision = if st.rd_shutdown { STATUS_PIPE_DISCONNECTED } else if st.reset { STATUS_CONNECTION_RESET }
            else if !queued && ((!force_async && st.nonblocking) || ready) { STATUS_ALERTED } else { STATUS_PENDING };
        if decision == STATUS_PENDING && !force_async && st.nonblocking { decision = STATUS_DEVICE_NOT_READY; }
        st.reset_events(if dest.oob { AFD_POLL_OOB } else { AFD_POLL_READ });
        (decision, st.nonblocking, timeout)
    });
    // The reset events are reselected once the immediate receive consumed
    // what it could, so data it took is not reported again.
    let reselect = || super::control::reselect(&call.socket);
    let mut decision = decision;
    if decision == STATUS_ALERTED {
        let write = |va: u64, bytes: &[u8]| { let _ = uaccess::copy_to_user(va, bytes); };
        match try_recv(&file, &dest, &write) {
            Ok((st, info)) => { let rv = call.reply(st, info, &[], false); reselect(); return rv; }
            Err(errno) if eagain(errno) && (force_async || !nonblocking) => decision = STATUS_PENDING,
            Err(errno) => { let rv = call.reply(status_of(errno), 0, &[], false); reselect(); return rv; }
        }
    }
    if decision != STATUS_PENDING { reselect(); return status(decision); }
    let deadline = if timeout_ms != 0 { timekeeper::monotonic_ns().saturating_add(u64::from(timeout_ms) * NS_PER_MS) } else { 0 };
    call.hold(Queue::Read, deadline, STATUS_IO_TIMEOUT, |reporter| Box::new(RecvOp { reporter: Some(reporter), dest }))
}

/// A held receive.
struct RecvOp { reporter: Option<Reporter>, dest: RecvDest }

impl SockAsync for RecvOp {
    fn attempt(&mut self, socket: &Arc<NtSocket>) -> Attempt {
        let Some(file) = socket.native() else { return Attempt::Done { status: STATUS_INVALID_HANDLE, info: 0 } };
        let Some(reporter) = self.reporter.as_ref() else { return Attempt::Done { status: STATUS_CANCELLED, info: 0 } };
        let write = |va: u64, bytes: &[u8]| reporter.write(va, bytes);
        match try_recv(&file, &self.dest, &write) {
            Ok((status, info)) => Attempt::Done { status, info },
            Err(errno) if eagain(errno) => Attempt::Pending,
            Err(errno) => Attempt::Done { status: status_of(errno), info: 0 },
        }
    }
    fn finish(mut self: Box<Self>, status: u32, info: u64) {
        if let Some(reporter) = self.reporter.take() { reporter.done(status, info, &[]); }
    }
}

/// `IOCTL_AFD_RECV` and `IOCTL_AFD_WINE_RECVMSG`. # Sleeps: may
pub(super) fn recv_control(call: &Call) -> u64 {
    if call.code == IOCTL_AFD_RECV {
        let Some(params) = RecvParams::parse(&call.input) else { return status(STATUS_INVALID_PARAMETER) };
        if !params.valid() { return status(STATUS_INVALID_PARAMETER); }
        let Some(iov) = read_wsabufs(params.buffers, params.count) else { return status(STATUS_ACCESS_VIOLATION) };
        let dest = RecvDest { iov, peek: params.msg_flags & AFD_MSG_PEEK != 0, oob: params.msg_flags & AFD_MSG_OOB != 0,
            addr: 0, addr_len_ptr: 0, addr_len: 0, control: 0, ws_flags: 0 };
        return recv(call, dest, params.recv_flags & AFD_RECV_FORCE_ASYNC != 0);
    }
    let Some(params) = RecvmsgParams::parse(&call.input) else { return status(STATUS_BUFFER_TOO_SMALL) };
    let Some(flags) = read_u32(params.ws_flags) else { return status(STATUS_ACCESS_VIOLATION) };
    let Some(iov) = read_wsabufs(params.buffers, params.count) else { return status(STATUS_ACCESS_VIOLATION) };
    let addr_len = if params.addr_len != 0 { read_u32(params.addr_len).unwrap_or(0) as i32 } else { 0 };
    let dest = RecvDest { iov, peek: flags & WS_MSG_PEEK != 0, oob: flags & WS_MSG_OOB != 0, addr: params.addr,
        addr_len_ptr: params.addr_len, addr_len, control: params.control, ws_flags: params.ws_flags };
    recv(call, dest, params.force_async)
}

/// One gathered send.
struct SendPlan { data: Vec<u8>, dest: Option<UnixAddr>, oob: bool, sent: usize }

/// One send attempt from `plan.sent`; `Ok(true)` once everything went. # C: O(data)
fn try_send(task: &sched::Task, file: &vfs::FileRef, plan: &mut SendPlan) -> Result<bool, i32> {
    let mut retried = false;
    loop {
        match native::send(task, file, &plan.data[plan.sent..], plan.dest.as_ref(), plan.oob) {
            Ok(n) => { plan.sent += n; return Ok(plan.sent == plan.data.len()); }
            Err(errno) if errno == Errno::Eisconn as i32 && plan.dest.is_some() => plan.dest = None,
            // A connected datagram socket's first send after an ICMP port
            // unreachable reports it once; Windows ignores that report.
            Err(errno) if errno == Errno::Econnrefused as i32 && !retried => retried = true,
            Err(errno) => return Err(errno),
        }
    }
}

/// Issue one send. # Sleeps: may
pub(super) fn send(call: &Call, data: Vec<u8>, addr: Option<UnixAddr>, oob: bool, force_async: bool) -> u64 {
    let Some(file) = call.socket.native() else { return status(STATUS_INVALID_HANDLE) };
    let Some(task) = sched::registry::lookup(call.cur.tid) else { return status(STATUS_INVALID_HANDLE) };
    let (ty, unbound_dgram, family) = call.socket.with(|inner| (inner.st.ty, inner.st.ty == WS_SOCK_DGRAM && !inner.st.bound, inner.st.family));
    let mut bind_errno = 0;
    if unbound_dgram {
        if let Some(any) = any_addr(family) { bind_errno = native::bind(&file, &any); }
        match native::sockname(&file) {
            Ok(name) => { let addr = super::conn::win_addr(&name); call.socket.with(|inner| { inner.st.addr = addr; inner.st.bound = true; }); }
            Err(errno) => if bind_errno == 0 { bind_errno = errno; },
        }
    }
    let mut dest = if ty == WS_SOCK_STREAM { None } else { addr };
    if let Some(d) = dest.as_mut() { if ty == WS_SOCK_DGRAM && d.port() == 0 { d.set_port(DISCARD_PORT); } }
    let overlapped = !call.synchronous();
    let writable = native::poll(&file) & POLL_OUT != 0;
    let (decision, nonblocking, timeout_ms) = call.socket.with(|inner| {
        let st = &inner.st;
        let timeout = if !force_async && !st.nonblocking && overlapped { st.sndtimeo } else { 0 };
        let mut decision = if bind_errno != 0 { super::control::status_of(bind_errno) } else if st.wr_shutdown { STATUS_PIPE_DISCONNECTED }
            else if !inner.q.has(Queue::Write) && ((!force_async && st.nonblocking) || writable) { STATUS_ALERTED }
            else { STATUS_PENDING };
        if decision == STATUS_PENDING && !force_async && st.nonblocking { decision = STATUS_DEVICE_NOT_READY; }
        (decision, st.nonblocking, timeout)
    });
    let mut plan = SendPlan { data, dest, oob, sent: 0 };
    let mut decision = decision;
    if decision == STATUS_ALERTED {
        match try_send(&task, &file, &mut plan) {
            Ok(true) => return finish_send(call, STATUS_SUCCESS, plan.sent as u64),
            Ok(false) if !force_async && nonblocking => {
                // A short write on a nonblocking socket reports everything
                // sent and queues the rest in the background.
                let rest = SendPlan { data: plan.data[plan.sent..].to_vec(), dest: plan.dest, oob: plan.oob, sent: 0 };
                let total = plan.data.len() as u64;
                background_send(call, &task, rest);
                return finish_send(call, STATUS_SUCCESS, total);
            }
            Ok(false) => decision = STATUS_PENDING,
            Err(errno) if eagain(errno) && (force_async || !nonblocking) => decision = STATUS_PENDING,
            Err(errno) => return finish_send(call, status_of(errno), 0),
        }
    }
    if decision != STATUS_PENDING { return finish_send(call, decision, 0); }
    let deadline = if timeout_ms != 0 { timekeeper::monotonic_ns().saturating_add(u64::from(timeout_ms) * NS_PER_MS) } else { 0 };
    let held = call.hold(Queue::Write, deadline, STATUS_IO_TIMEOUT, |reporter| Box::new(SendOp { reporter: Some(reporter), task: Some(task), plan }));
    held
}

/// The discard service port a datagram to port 0 goes to.
const DISCARD_PORT: u16 = 9;

/// An unsuccessful send resets the write event. # C: O(1)
fn finish_send(call: &Call, st: u32, info: u64) -> u64 {
    if st != STATUS_SUCCESS { call.socket.with(|inner| inner.st.reset_events(AFD_POLL_WRITE)); super::control::reselect(&call.socket); }
    if is_error(st) { return status(st); }
    call.reply(st, info, &[], false)
}

/// Queue the rest of a short nonblocking write; nobody waits on it. # C: O(1)
fn background_send(call: &Call, task: &Arc<sched::Task>, plan: SendPlan) {
    let owner = sched::nt_object::IoOwner { pid: call.cur.thread_group.leader_pid().tid, tid: call.cur.tid, io_status: 0, port_bound: false, blocking: false };
    let op = sched::nt_object::socket::SockOp::new(owner, 0, 0, Box::new(SendOp { reporter: None, task: Some(Arc::clone(task)), plan }));
    call.socket.queue(Queue::Write, op);
    super::pump::kick(&call.socket);
}

/// A held send.
struct SendOp { reporter: Option<Reporter>, task: Option<Arc<sched::Task>>, plan: SendPlan }

impl SockAsync for SendOp {
    fn attempt(&mut self, socket: &Arc<NtSocket>) -> Attempt {
        let (Some(file), Some(task)) = (socket.native(), self.task.as_ref()) else { return Attempt::Done { status: STATUS_INVALID_HANDLE, info: 0 } };
        match try_send(task, &file, &mut self.plan) {
            Ok(true) => Attempt::Done { status: STATUS_SUCCESS, info: self.plan.sent as u64 },
            Ok(false) => Attempt::Pending,
            Err(errno) if eagain(errno) => Attempt::Pending,
            Err(errno) => Attempt::Done { status: status_of(errno), info: self.plan.sent as u64 },
        }
    }
    fn finish(mut self: Box<Self>, status: u32, info: u64) {
        if let Some(reporter) = self.reporter.take() { reporter.done(status, info, &[]); }
    }
}

/// Gather `iov` from the caller. # C: O(bytes)
fn gather(iov: &[WsaBuf]) -> Option<Vec<u8>> {
    let total: usize = iov.iter().map(|b| b.len as usize).sum();
    if total > MAX_TRANSFER { return None; }
    let mut data = Vec::with_capacity(total);
    for buf in iov {
        let start = data.len();
        data.resize(start + buf.len as usize, 0);
        if buf.len != 0 && uaccess::copy_from_user(&mut data[start..], buf.buf).is_err() { return None; }
    }
    Some(data)
}

/// `IOCTL_AFD_WINE_SENDMSG`. # Sleeps: may
pub(super) fn send_control(call: &Call) -> u64 {
    let Some(params) = SendmsgParams::parse(&call.input) else { return status(STATUS_BUFFER_TOO_SMALL) };
    let Some(iov) = read_wsabufs(params.buffers, params.count) else { return status(STATUS_ACCESS_VIOLATION) };
    let Some(data) = gather(&iov) else { return status(STATUS_ACCESS_VIOLATION) };
    let addr = if params.addr != 0 {
        let mut raw = vec![0u8; params.addr_len as usize];
        if uaccess::copy_from_user(&mut raw, params.addr).is_err() { return status(STATUS_ACCESS_VIOLATION); }
        let ty = call.socket.with(|inner| inner.st.ty);
        match win_to_unix(&raw) { Some(addr) => Some(addr), None if ty != WS_SOCK_STREAM => return status(STATUS_ACCESS_VIOLATION), None => None }
    } else { None };
    send(call, data, addr, params.ws_flags & WS_MSG_OOB != 0, params.force_async)
}

/// `IOCTL_AFD_WINE_TRANSMIT` (`TransmitFile`): not yet carried by the socket
/// server.
pub(super) fn transmit(_call: &Call) -> u64 { status(STATUS_NOT_SUPPORTED) }

/// `NtReadFile`/`NtWriteFile` on a socket handle: a receive or send that is
/// always allowed to wait. # Sleeps: may
pub(crate) fn file_io(cur: &sched::Task, object: &Arc<sched::nt_object::NtObject>, socket: &Arc<NtSocket>,
                      report: crate::nt_io_report::IoReport, length: u32, write: bool) -> u64 {
    let call = Call { cur, object: Arc::clone(object), socket: Arc::clone(socket), code: 0, input: Vec::new(), in_ptr: 0,
        output: 0, out_len: 0, report: crate::nt_io_report::IoReport { buffer: 0, ..report } };
    if socket.native().is_none() { return status(STATUS_INVALID_HANDLE); }
    let iov = alloc::vec![WsaBuf { len: length, buf: report.buffer }];
    if write {
        let Some(data) = gather(&iov) else { return status(STATUS_ACCESS_VIOLATION) };
        return send(&call, data, None, false, true);
    }
    let dest = RecvDest { iov, peek: false, oob: false, addr: 0, addr_len_ptr: 0, addr_len: 0, control: 0, ws_flags: 0 };
    recv(&call, dest, true)
}
