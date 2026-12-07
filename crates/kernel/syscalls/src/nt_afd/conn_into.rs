//! Accept-into (`AcceptEx`), deferred accept, shutdown and the two name
//! queries.

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use sched::nt_object::socket::uapi::*;
use sched::nt_object::socket::{Attempt, Conn, NtSocket, Queue, SockAsync, SockOp};
use sched::nt_object::NtObject;
use syscall::errno::Errno;
use super::abi::*;
use super::conn::{install, record_names, socket_object};
use super::control::{reselect, status_of};
use super::issue::{Call, Reporter};
use super::native;

const ACCEPT_INTO_ACCESS: u32 = 0x0080 | 0x0100 | 0x0001;
const SHUT_WR: u32 = 1;
fn status(raw: u32) -> u64 { u64::from(raw) }

/// `IOCTL_AFD_WINE_ACCEPT_INTO`: accept onto an existing socket, then
/// optionally receive into the head of the output, then report the local
/// and remote names after it. Always held. # Sleeps: may
pub(crate) fn accept_into(call: &Call) -> u64 {
    let Some(params) = AcceptIntoParams::parse(&call.input) else { return status(STATUS_BUFFER_TOO_SMALL) };
    let (recv_len, local_len) = (params.recv_len as usize, params.local_len as usize);
    if call.out_len < recv_len || call.out_len - recv_len < local_len { return status(STATUS_BUFFER_TOO_SMALL); }
    if call.out_len - recv_len - local_len < 4 { return status(STATUS_INVALID_PARAMETER); }
    let target = match socket_object(call.cur, u64::from(params.accept_handle), ACCEPT_INTO_ACCESS) { Ok(object) => object, Err(st) => return status(st) };
    let Some(acceptsock) = target.socket().cloned() else { return status(STATUS_OBJECT_TYPE_MISMATCH) };
    if acceptsock.with(|inner| inner.q.has(Queue::AcceptRecv)) { return status(STATUS_INVALID_PARAMETER); }
    let Some(reporter) = call.reporter() else { return status(STATUS_INVALID_PARAMETER) };
    let retired = Arc::clone(&reporter.retired);
    let mut owner = sched::nt_object::IoOwner::issued(call.cur, &call.object, call.report.io_status, call.report.apc_context, call.report.event);
    owner.blocking = call.synchronous();
    let task = sched::registry::lookup(call.cur.tid);
    let body = AcceptInto { reporter: Some(reporter), listener: Arc::downgrade(&call.socket), target: Arc::clone(&target), task,
        recv_len, local_len, out_len: call.out_len, accepted: false, out: Vec::new(), received: 0 };
    let op = SockOp::new(owner, 0, 0, Box::new(body));
    acceptsock.with(|inner| inner.st.wparam = u64::from(params.accept_handle));
    acceptsock.queue(Queue::AcceptRecv, Arc::clone(&op));
    call.socket.queue(Queue::Accept, Arc::clone(&op));
    call.wait_for(&call.socket, &op, &retired)
}

/// An accept-into: accept on the listener, receive on the accepted socket.
struct AcceptInto {
    reporter: Option<Reporter>,
    listener: alloc::sync::Weak<NtSocket>,
    target: Arc<NtObject>,
    task: Option<Arc<sched::Task>>,
    recv_len: usize,
    local_len: usize,
    out_len: usize,
    accepted: bool,
    out: Vec<u8>,
    received: u64,
}

impl AcceptInto {
    fn acceptsock(&self) -> Option<Arc<NtSocket>> { self.target.socket().cloned() }

    /// Accept onto the target socket (the listener's deferred socket's host
    /// socket, or a new connection). # C: O(1)
    fn accept(&mut self, listener: &Arc<NtSocket>) -> Result<(), u32> {
        let acceptsock = self.acceptsock().ok_or(STATUS_INVALID_HANDLE)?;
        let file = if let Some(deferred) = listener.deferred.lock().take() {
            deferred.socket().and_then(|socket| socket.native()).ok_or(STATUS_INVALID_HANDLE)?
        } else {
            let task = self.task.as_ref().ok_or(STATUS_CANCELLED)?;
            native::accept(task, &listener.native().ok_or(STATUS_INVALID_HANDLE)?).map_err(status_of)?
        };
        let now = timekeeper::monotonic_ns();
        let (proto, ty, family) = listener.with(|inner| (inner.st.proto, inner.st.ty, inner.st.family));
        acceptsock.with(|inner| {
            let st = &mut inner.st;
            st.conn = Conn::Connected;
            st.bound = true;
            st.pending = 0;
            st.reported = 0;
            (st.proto, st.ty, st.family) = (proto, ty, family);
            st.wparam = 0;
            st.connect_time_ns = now;
        });
        acceptsock.deferred.lock().take();
        record_names(&acceptsock, &file);
        install(&acceptsock, file);
        listener.with(|inner| inner.st.reset_events(AFD_POLL_ACCEPT));
        reselect(listener);
        Ok(())
    }

    /// Receive the head data, then build the name block; `Pending` while
    /// the first receive would block. # Sleeps: may
    fn fill(&mut self) -> Attempt {
        let Some(acceptsock) = self.acceptsock() else { return Attempt::Done { status: STATUS_INVALID_HANDLE, info: 0 } };
        let Some(file) = acceptsock.native() else { return Attempt::Done { status: STATUS_INVALID_HANDLE, info: 0 } };
        let mut out = vec![0u8; self.out_len];
        let mut size = 0usize;
        if self.recv_len != 0 {
            match native::recv(&file, self.recv_len, false, false) {
                Ok(rcv) => { size = rcv.data.len(); out[..size].copy_from_slice(&rcv.data); }
                Err(errno) if errno == Errno::Eagain as i32 && !self.accepted => {
                    self.accepted = true;
                    super::pump::defer(&acceptsock);
                    return Attempt::Detach;
                }
                Err(errno) if errno == Errno::Eagain as i32 => return Attempt::Pending,
                Err(errno) => return Attempt::Done { status: status_of(errno), info: 0 },
            }
        }
        if self.local_len != 0 {
            if self.local_len < 4 { return Attempt::Done { status: STATUS_BUFFER_TOO_SMALL, info: 0 }; }
            let at = self.recv_len;
            let Some(name) = native::sockname(&file).ok().and_then(|addr| unix_to_win(addr.as_bytes(), self.local_len - 4))
                else { return Attempt::Done { status: STATUS_INVALID_PARAMETER, info: 0 } };
            out[at..at + 4].copy_from_slice(&(name.len() as u32).to_le_bytes());
            out[at + 4..at + 4 + name.len()].copy_from_slice(&name);
        }
        let at = self.recv_len + self.local_len;
        let peer = match native::peername(&file) { Ok(addr) => addr, Err(errno) => return Attempt::Done { status: status_of(errno), info: 0 } };
        let Some(name) = unix_to_win(peer.as_bytes(), self.out_len - at - 4) else { return Attempt::Done { status: STATUS_INVALID_PARAMETER, info: 0 } };
        out[at..at + 4].copy_from_slice(&(name.len() as u32).to_le_bytes());
        out[at + 4..at + 4 + name.len()].copy_from_slice(&name);
        self.out = out;
        self.received = size as u64;
        Attempt::Done { status: STATUS_SUCCESS, info: size as u64 }
    }
}

impl SockAsync for AcceptInto {
    fn attempt(&mut self, socket: &Arc<NtSocket>) -> Attempt {
        let from_listener = self.listener.upgrade().is_some_and(|listener| Arc::ptr_eq(&listener, socket));
        if from_listener && !self.accepted {
            match self.accept(socket) {
                Ok(()) => {}
                Err(STATUS_DEVICE_NOT_READY) => return Attempt::Pending,
                Err(st) => return Attempt::Done { status: st, info: 0 },
            }
            return self.fill();
        }
        if !from_listener && self.accepted { return self.fill(); }
        Attempt::Pending
    }
    fn finish(mut self: Box<Self>, status: u32, info: u64) {
        let out = core::mem::take(&mut self.out);
        if let Some(reporter) = self.reporter.take() { reporter.done(status, info, if status == STATUS_SUCCESS { &out } else { &[] }); }
    }
}

/// `IOCTL_AFD_WINE_DEFER`: the next accept on this listener hands out the
/// named socket. # C: O(1)
pub(crate) fn defer(call: &Call) -> u64 {
    let Some(raw) = call.input.get(..4) else { return status(STATUS_BUFFER_TOO_SMALL) };
    let handle = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let object = match socket_object(call.cur, u64::from(handle), 0) { Ok(object) => object, Err(st) => return status(st) };
    *call.socket.deferred.lock() = Some(object);
    call.reply(STATUS_SUCCESS, 0, &[], false)
}

/// `IOCTL_AFD_WINE_SHUTDOWN`. The receive side is only marked; the send
/// side shuts once queued sends drain. # C: O(1)
pub(crate) fn shutdown(call: &Call) -> u64 {
    let Some(raw) = call.input.get(..4) else { return status(STATUS_BUFFER_TOO_SMALL) };
    let how = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if how > SD_BOTH { return status(STATUS_INVALID_PARAMETER); }
    let shut_now = call.socket.with(|inner| {
        if !matches!(inner.st.conn, Conn::Connected | Conn::Connectionless) { return Err(STATUS_INVALID_CONNECTION); }
        let st = &mut inner.st;
        if how != SD_SEND { st.rd_shutdown = true; }
        let mut now = false;
        if how != SD_RECEIVE {
            st.wr_shutdown = true;
            if inner.q.has(Queue::Write) { inner.st.wr_shutdown_pending = true; } else { now = true; }
        }
        if how == SD_BOTH {
            let st = &mut inner.st;
            st.event = None; st.window = 0; st.mask = 0; st.nonblocking = true;
        }
        Ok(now)
    });
    match shut_now {
        Err(st) => return status(st),
        Ok(true) => if let Some(file) = call.socket.native() { native::shutdown(&file, SHUT_WR); },
        Ok(false) => {}
    }
    reselect(&call.socket);
    call.reply(STATUS_SUCCESS, 0, &[], false)
}

/// `IOCTL_AFD_GETSOCKNAME`. # C: O(1)
pub(crate) fn sockname(call: &Call) -> u64 {
    let (bound, addr) = call.socket.with(|inner| (inner.st.bound, inner.st.addr));
    if !bound { return status(STATUS_INVALID_PARAMETER); }
    if call.out_len < addr.len { return status(STATUS_BUFFER_TOO_SMALL); }
    call.reply(STATUS_SUCCESS, addr.len as u64, addr.as_bytes(), false)
}

/// `IOCTL_AFD_WINE_GETPEERNAME`. # C: O(1)
pub(crate) fn peername(call: &Call) -> u64 {
    let answer = call.socket.with(|inner| {
        if !matches!(inner.st.conn, Conn::Connected | Conn::Connecting | Conn::Connectionless) { return Err(STATUS_INVALID_CONNECTION); }
        if inner.q.has(Queue::Connect) { return Err(STATUS_INVALID_CONNECTION); }
        if inner.st.peer_addr.len == 0 && inner.st.ty == WS_SOCK_DGRAM { return Err(STATUS_INVALID_CONNECTION); }
        Ok(inner.st.peer_addr)
    });
    let addr = match answer { Ok(addr) => addr, Err(st) => return status(st) };
    if call.out_len < addr.len { return status(STATUS_BUFFER_TOO_SMALL); }
    call.reply(STATUS_SUCCESS, addr.len as u64, addr.as_bytes(), false)
}
