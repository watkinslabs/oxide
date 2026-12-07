//! `IOCTL_AFD_POLL` (`select`, `WSAPoll`): one request over several
//! sockets, completed by the first event a named socket signals that the
//! request asked for, by its timeout, or at once when the timeout is zero.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use sched::nt_object::socket::poll::{self, PollEntry, PollReq, PollSignal};
use sched::nt_object::socket::status::ntstatus;
use sched::nt_object::socket::uapi::*;
use sched::nt_object::socket::Conn;
use super::abi::{PollParams, PollSocket};
use super::issue::Call;

fn status(raw: u32) -> u64 { u64::from(raw) }

/// `IOCTL_AFD_POLL`. # Sleeps: may
pub(super) fn poll(call: &Call) -> u64 {
    if call.out_len < call.input.len() { return status(STATUS_INVALID_PARAMETER); }
    let Some(params) = PollParams::parse(&call.input) else { return status(STATUS_INVALID_PARAMETER) };
    if params.sockets.is_empty() { return status(STATUS_INVALID_PARAMETER); }
    let mut entries = Vec::with_capacity(params.sockets.len());
    for entry in &params.sockets {
        let object = match super::conn::socket_object(call.cur, entry.socket, 0) { Ok(object) => object, Err(st) => return status(st) };
        let Some(socket) = object.socket().cloned() else { return status(STATUS_OBJECT_TYPE_MISMATCH) };
        entries.push(PollEntry { socket, handle: entry.socket, mask: entry.flags, flags: 0, status: 0 });
    }
    let deadline = if params.timeout == 0 { 0 } else {
        crate::nt_time_common::wait_deadline_ns(params.timeout, timekeeper::monotonic_ns(), timekeeper::realtime_ns()).unwrap_or(0)
    };
    let Some(reporter) = call.reporter() else { return status(STATUS_INVALID_PARAMETER) };
    let retired = Arc::clone(&reporter.retired);
    let (timeout, exclusive) = (params.timeout, params.exclusive);
    let completion = Box::new(move |st: u32, signals: Vec<PollSignal>| {
        let out: Vec<PollSocket> = signals.iter().map(|s| PollSocket { socket: s.handle, flags: s.flags, status: s.status }).collect();
        let bytes = PollParams::encode_output(timeout, exclusive, &out);
        reporter.done(st, bytes.len() as u64, &bytes);
    });
    let mut owner = sched::nt_object::IoOwner::issued(call.cur, &call.object, call.report.io_status, call.report.apc_context, call.report.event);
    owner.blocking = call.synchronous();
    let req = PollReq::new(owner, exclusive, timeout, deadline, &call.socket, entries, completion);
    poll::register(&req);
    for socket in req.sockets() {
        super::pump::kick(&socket);
        let (connect_error, mask) = socket.with(|inner| {
            (if inner.st.conn != Conn::Connecting { inner.st.errors[AFD_POLL_BIT_CONNECT_ERR] } else { 0 }, req.mask_for(&socket))
        });
        if connect_error != 0 && mask & AFD_POLL_CONNECT_ERR != 0 { req.signal(&socket, AFD_POLL_CONNECT_ERR, ntstatus(connect_error)); }
        // The issue scan dispatches even an empty host event: state flags
        // (connected, reset) answer without any readiness.
        let oobinline = socket.native().is_some_and(|file| super::native::oobinline(&file));
        let state_flags = socket.with(|inner| inner.st.poll_flags(0, oobinline));
        req.signal_state(&socket, state_flags);
    }
    if params.timeout == 0 || req.any_signalled() { poll::complete(&req, STATUS_SUCCESS); }
    else {
        req.set_pending();
        // A signal recorded between the scan and the hold completes it here.
        if req.any_signalled() { poll::complete(&req, STATUS_SUCCESS); }
        else { super::pump::arm_poll_timer(deadline); }
    }
    use sched::nt_object::socket::handoff::{handoff, Handoff};
    if let Handoff::Return(st) = handoff(*retired.lock(), call.synchronous()) { return status(st); }
    // SAFETY: native NT service in process context; no socket lock is held here.
    let _ = unsafe { call.socket.wait_retired(|| retired.lock().is_some(), None, 0) };
    let done = *retired.lock();
    status(done.unwrap_or(STATUS_PENDING))
}
