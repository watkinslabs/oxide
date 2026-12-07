//! Held operations: cancellation by scope, termination of a queue, and the
//! system-wide poll registry.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use sync::{Spinlock, TaskList as TestLock};
use super::object::*;
use super::poll::{self, PollEntry, PollReq, PollSignal};
use super::uapi::*;
use crate::nt_object::{IoCancel, IoOwner};

type Log = Arc<Spinlock<Vec<(u32, u64)>, TestLock>>;

struct Probe { log: Log, ready: bool }

impl SockAsync for Probe {
    fn attempt(&mut self, _: &Arc<NtSocket>) -> Attempt {
        if self.ready { Attempt::Done { status: STATUS_SUCCESS, info: 7 } } else { Attempt::Pending }
    }
    fn finish(self: Box<Self>, status: u32, info: u64) { self.log.lock().push((status, info)); }
}

fn owner(tid: u32) -> IoOwner { IoOwner { pid: 1, tid, io_status: 0x1000 + u64::from(tid), port_bound: false, blocking: false } }

fn op(log: &Log, tid: u32) -> Arc<SockOp> { SockOp::new(owner(tid), 0, 0, Box::new(Probe { log: Arc::clone(log), ready: false })) }

#[test]
fn cancel_retires_only_the_scope() {
    let socket = NtSocket::new(0);
    let log: Log = Arc::new(Spinlock::new(Vec::new()));
    socket.queue(Queue::Read, op(&log, 1));
    socket.queue(Queue::Write, op(&log, 2));
    assert!(socket.cancel(IoCancel::Thread { pid: 1, tid: 1 }, STATUS_CANCELLED));
    assert_eq!(*log.lock(), [(STATUS_CANCELLED, 0)]);
    assert!(socket.with(|inner| inner.q.read.is_empty() && inner.q.write.len() == 1));
    assert!(!socket.cancel(IoCancel::Thread { pid: 1, tid: 9 }, STATUS_CANCELLED));
}

#[test]
fn cancel_of_a_taken_body_only_marks_it() {
    let socket = NtSocket::new(0);
    let log: Log = Arc::new(Spinlock::new(Vec::new()));
    let held = op(&log, 3);
    socket.queue(Queue::Read, Arc::clone(&held));
    let body = held.take().unwrap();
    assert!(socket.cancel(IoCancel::Process { pid: 1, io_status: None }, STATUS_CANCELLED));
    assert!(log.lock().is_empty(), "the attempting pump owns the retirement");
    assert_eq!(held.cancel_status(), STATUS_CANCELLED);
    held.put_back(body);
    assert!(socket.with(|inner| inner.q.read.len() == 1));
}

#[test]
fn last_handle_close_ends_every_queue() {
    let socket = NtSocket::new(0);
    let log: Log = Arc::new(Spinlock::new(Vec::new()));
    socket.queue(Queue::Connect, op(&log, 1));
    socket.queue(Queue::Read, op(&log, 2));
    super::last_handle_closed(&socket);
    let mut seen = log.lock().clone();
    seen.sort();
    assert_eq!(seen, [(crate::nt_object::STATUS_HANDLES_CLOSED, 0), (STATUS_CANCELLED, 0)]);
}

#[test]
fn pump_claim_reruns_when_requested() {
    let socket = NtSocket::new(0);
    assert!(socket.pump_begin());
    assert!(!socket.pump_begin(), "a second pump defers to the running one");
    assert!(socket.pump_end(), "the deferral asks the running pump for another pass");
    assert!(!socket.pump_end());
    assert!(socket.pump_begin());
    assert!(!socket.pump_end());
}

fn poll_req(issuer: &Arc<NtSocket>, sockets: &[(&Arc<NtSocket>, u32)], exclusive: bool, out: &Arc<Spinlock<Option<(u32, Vec<PollSignal>)>, TestLock>>) -> Arc<PollReq> {
    let entries = sockets.iter().enumerate().map(|(index, (socket, mask))| PollEntry {
        socket: Arc::clone(socket), handle: 0x10 + index as u64, mask: *mask, flags: 0, status: 0 }).collect();
    let sink = Arc::clone(out);
    PollReq::new(owner(1), exclusive, -1, 0, issuer, entries, Box::new(move |status, signals| { *sink.lock() = Some((status, signals)); }))
}

#[test]
fn held_poll_completes_on_a_matching_signal_only() {
    let (a, b) = (NtSocket::new(0), NtSocket::new(0));
    let out = Arc::new(Spinlock::new(None));
    let req = poll_req(&a, &[(&a, AFD_POLL_READ), (&b, AFD_POLL_WRITE)], false, &out);
    poll::register(&req);
    req.set_pending();
    assert_eq!(poll::interest(&b), AFD_POLL_WRITE);
    poll::signal_socket(&b, AFD_POLL_READ, 0);
    assert!(out.lock().is_none(), "a flag outside the mask does not signal");
    poll::signal_socket(&b, AFD_POLL_WRITE | AFD_POLL_READ, 0);
    assert_eq!(*out.lock(), Some((STATUS_SUCCESS, alloc::vec![PollSignal { handle: 0x11, flags: AFD_POLL_WRITE, status: 0 }])));
    assert_eq!(poll::interest(&b), 0, "a completed request holds no interest");
}

#[test]
fn closing_a_polled_socket_reports_close() {
    let a = NtSocket::new(0);
    let out = Arc::new(Spinlock::new(None));
    let req = poll_req(&a, &[(&a, AFD_POLL_READ)], false, &out);
    poll::register(&req);
    req.set_pending();
    poll::socket_closed(&a);
    assert_eq!(*out.lock(), Some((STATUS_SUCCESS, alloc::vec![PollSignal { handle: 0x10, flags: AFD_POLL_CLOSE, status: 0 }])));
}

#[test]
fn newer_exclusive_poll_completes_the_older() {
    let a = NtSocket::new(0);
    let (first, second) = (Arc::new(Spinlock::new(None)), Arc::new(Spinlock::new(None)));
    let old = poll_req(&a, &[(&a, AFD_POLL_READ)], true, &first);
    poll::register(&old);
    old.set_pending();
    let new = poll_req(&a, &[(&a, AFD_POLL_READ)], true, &second);
    poll::register(&new);
    assert_eq!(*first.lock(), Some((STATUS_SUCCESS, Vec::new())));
    assert!(second.lock().is_none());
    assert_eq!(a.main_poll.load(core::sync::atomic::Ordering::Acquire), new.id);
    poll::complete(&new, STATUS_TIMEOUT);
    assert_eq!(*second.lock(), Some((STATUS_TIMEOUT, Vec::new())));
}

#[test]
fn poll_cancel_matches_issuer_and_scope() {
    let (a, b) = (NtSocket::new(0), NtSocket::new(0));
    let out = Arc::new(Spinlock::new(None));
    let req = poll_req(&a, &[(&b, AFD_POLL_READ)], false, &out);
    poll::register(&req);
    req.set_pending();
    assert!(!poll::cancel(&b, IoCancel::Process { pid: 1, io_status: None }, STATUS_CANCELLED));
    assert!(poll::cancel(&a, IoCancel::Process { pid: 1, io_status: None }, STATUS_CANCELLED));
    assert_eq!(*out.lock(), Some((STATUS_CANCELLED, Vec::new())));
}

fn v4(port: u16, addr: [u8; 4]) -> super::bound::BoundAddr {
    let mut bytes = [0u8; 16];
    bytes[..4].copy_from_slice(&addr);
    super::bound::BoundAddr { v6: false, port, addr: bytes }
}

#[test]
fn tcp_bind_conflicts_follow_reuse_and_exclusive_rules() {
    use super::bound::{check, register, release};
    let a = v4(40001, [127, 0, 0, 1]);
    assert_eq!(check(&a, false, false, true), None);
    let held = register(&a, false, false, true);
    assert_eq!(check(&a, false, false, true), Some(STATUS_SHARING_VIOLATION));
    assert_eq!(check(&a, false, true, true), Some(STATUS_ACCESS_DENIED), "reuse cannot share an exclusive bind");
    assert_eq!(check(&v4(40001, [10, 0, 0, 1]), false, false, true), None, "another address of the port is free");
    assert_eq!(check(&v4(40001, [0; 4]), true, false, true), Some(STATUS_SHARING_VIOLATION), "an exclusive any-address bind covers the port");
    release(&held);
    assert_eq!(check(&a, false, false, true), None);
    let shared = register(&a, false, true, true);
    assert_eq!(check(&a, false, true, true), None, "two reuse binds share");
    release(&shared);
}

#[test]
fn dual_stack_bind_claims_the_mapped_ipv4_address() {
    use super::bound::{check, register, release, BoundAddr};
    let mut mapped = [0u8; 16];
    mapped[10] = 0xff; mapped[11] = 0xff; mapped[12..].copy_from_slice(&[127, 0, 0, 2]);
    let v6 = BoundAddr { v6: true, port: 40002, addr: mapped };
    let held = register(&v6, false, false, false);
    assert_eq!(held.len(), 2);
    assert_eq!(check(&v4(40002, [127, 0, 0, 2]), false, false, true), Some(STATUS_SHARING_VIOLATION));
    release(&held);
    assert_eq!(check(&v4(40002, [127, 0, 0, 2]), false, false, true), None);
}

#[test]
fn issue_scan_reports_state_flags_without_host_readiness() {
    // A connected socket with a full send buffer and nothing to read: the
    // poll answers AFD_POLL_CONNECT at once instead of timing out.
    let a = NtSocket::new(0);
    let flags = a.with(|inner| { inner.st.conn = super::Conn::Connected; inner.st.poll_flags(0, false) });
    assert_eq!(flags, AFD_POLL_CONNECT);
    let out = Arc::new(Spinlock::new(None));
    let req = poll_req(&a, &[(&a, !0)], false, &out);
    poll::register(&req);
    assert!(req.signal_state(&a, flags));
    assert!(req.any_signalled());
    poll::complete(&req, STATUS_SUCCESS);
    assert_eq!(*out.lock(), Some((STATUS_SUCCESS, alloc::vec![PollSignal { handle: 0x10, flags: AFD_POLL_CONNECT, status: 0 }])));
}

#[test]
fn issue_scan_keeps_a_readiness_signal() {
    let a = NtSocket::new(0);
    let out = Arc::new(Spinlock::new(None));
    let req = poll_req(&a, &[(&a, !0)], false, &out);
    poll::register(&req);
    assert!(req.signal(&a, AFD_POLL_READ | AFD_POLL_CONNECT, 0));
    assert!(!req.signal_state(&a, AFD_POLL_CONNECT), "an entry the dispatch signalled keeps its flags");
    poll::complete(&req, STATUS_SUCCESS);
    assert_eq!(*out.lock(), Some((STATUS_SUCCESS, alloc::vec![PollSignal { handle: 0x10, flags: AFD_POLL_READ | AFD_POLL_CONNECT, status: 0 }])));
}

#[test]
fn held_poll_naming_a_socket_twice_reports_the_first_entry_only() {
    let a = NtSocket::new(0);
    let out = Arc::new(Spinlock::new(None));
    let req = poll_req(&a, &[(&a, AFD_POLL_READ), (&a, AFD_POLL_READ)], false, &out);
    poll::register(&req);
    req.set_pending();
    poll::signal_socket(&a, AFD_POLL_READ, 0);
    assert_eq!(*out.lock(), Some((STATUS_SUCCESS, alloc::vec![PollSignal { handle: 0x10, flags: AFD_POLL_READ, status: 0 }])));
}

#[test]
fn issue_time_signal_reports_every_entry_naming_the_socket() {
    let a = NtSocket::new(0);
    let out = Arc::new(Spinlock::new(None));
    let req = poll_req(&a, &[(&a, AFD_POLL_WRITE), (&a, AFD_POLL_WRITE | AFD_POLL_CONNECT)], false, &out);
    poll::register(&req);
    assert!(req.signal(&a, AFD_POLL_WRITE | AFD_POLL_CONNECT, 0));
    poll::complete(&req, STATUS_SUCCESS);
    assert_eq!(*out.lock(), Some((STATUS_SUCCESS, alloc::vec![PollSignal { handle: 0x10, flags: AFD_POLL_WRITE, status: 0 },
        PollSignal { handle: 0x11, flags: AFD_POLL_WRITE | AFD_POLL_CONNECT, status: 0 }])));
}
