//! The socket server's readiness owner. A socket's host description is
//! watched; every readiness change, every state change that alters what
//! the socket waits for, and every held operation's deadline runs the pump
//! once. The pump turns host readiness into the Windows transition, runs
//! held operations that can now progress, posts selected events and
//! signals polls — in that order, as the object server does.

use alloc::{boxed::Box, sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;
use sched::nt_object::socket::status::ntstatus;
use sched::nt_object::socket::uapi::{STATUS_CONNECTION_RESET};
use sched::nt_object::socket::{poll, Attempt, NtSocket, Queue, Queued};
use vfs::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT, POLL_PRI};
use super::native;

/// Passes one pump makes before it lets a deferred rerun take over.
const PUMP_PASSES: usize = 8;
const TIMER_CPU: usize = 0;

/// Wake callback on the host description's wait source.
struct Watcher { socket: Weak<NtSocket>, me: Weak<Watcher>, queued: AtomicBool, timer_at: AtomicU64 }

impl vfs::EpollNotify for Watcher {
    fn notify(&self) {
        if self.queued.swap(true, Ordering::AcqRel) { return; }
        let raw = Weak::into_raw(self.me.clone()) as usize;
        if !sched::live::workqueue::queue_work(watch_work, raw) {
            self.queued.store(false, Ordering::Release);
            // SAFETY: `raw` came from `Weak::into_raw` above and was not consumed.
            drop(unsafe { Weak::from_raw(raw as *const Watcher) });
            klog::write_raw(b"[AFD] pump work refused: workqueue full\n");
        }
    }
}

/// The subscription a socket holds; dropping it stops the watch.
struct Watch { subs: Arc<vfs::PollSubscribers>, id: u32, watcher: Arc<Watcher> }

impl Drop for Watch {
    fn drop(&mut self) { self.subs.unsubscribe(self.id); }
}

fn watch_work(raw: usize) {
    // SAFETY: `raw` is a `Weak<Watcher>` leaked by `notify` for this work item.
    let weak = unsafe { Weak::from_raw(raw as *const Watcher) };
    let Some(watcher) = weak.upgrade() else { return };
    watcher.queued.store(false, Ordering::Release);
    if let Some(socket) = watcher.socket.upgrade() { run(&socket); }
}

fn timer_work(raw: usize) {
    // SAFETY: `raw` is a `Weak<Watcher>` leaked by `arm_timer` for this item.
    let weak = unsafe { Weak::from_raw(raw as *const Watcher) };
    let Some(watcher) = weak.upgrade() else { return };
    watcher.timer_at.store(0, Ordering::Release);
    if let Some(socket) = watcher.socket.upgrade() { run(&socket); }
}

/// Watch `file`, the socket's host description, replacing any earlier watch. # C: O(1)
pub(super) fn watch(socket: &Arc<NtSocket>, file: &vfs::FileRef) {
    let Some(subs) = file.poll_subscribers() else { return };
    let watcher = Arc::new_cyclic(|me| Watcher { socket: Arc::downgrade(socket), me: me.clone(), queued: AtomicBool::new(false), timer_at: AtomicU64::new(0) });
    let id = vfs::next_subscriber_id();
    let callback: Weak<dyn vfs::EpollNotify> = Arc::downgrade(&watcher) as Weak<dyn vfs::EpollNotify>;
    subs.subscribe(id, callback);
    *socket.watch.lock() = Some(Box::new(Watch { subs, id, watcher }));
}

/// Run the pump later, from process-context work: for a socket whose held
/// operation is being attempted by another socket's pump. # C: O(1)
pub(super) fn defer(socket: &Arc<NtSocket>) {
    let guard = socket.watch.lock();
    if let Some(watch) = guard.as_ref().and_then(|watch| watch.downcast_ref::<Watch>()) {
        vfs::EpollNotify::notify(watch.watcher.as_ref());
    }
}

/// Run the pump now, in the caller's process context; a pump already
/// running is asked for another pass instead. # Sleeps: may
pub(super) fn kick(socket: &Arc<NtSocket>) { run(socket); }

fn run(socket: &Arc<NtSocket>) {
    if !socket.pump_begin() { return; }
    loop {
        for _ in 0..PUMP_PASSES { if !pass(socket) { break; } }
        arm_timer(socket);
        if !socket.pump_end() { break; }
    }
}

/// Earliest held deadline: one timer per socket, re-armed when earlier. # C: O(ops)
fn arm_timer(socket: &Arc<NtSocket>) {
    let at = socket.with(|inner| inner.q.earliest_deadline());
    if at == 0 { return; }
    let guard = socket.watch.lock();
    let Some(watch) = guard.as_ref() else { return };
    let Some(watch) = watch.downcast_ref::<Watch>() else { return };
    let current = watch.watcher.timer_at.load(Ordering::Acquire);
    if current != 0 && current <= at { return; }
    watch.watcher.timer_at.store(at, Ordering::Release);
    let now = timekeeper::monotonic_ns();
    let raw = Weak::into_raw(Arc::downgrade(&watch.watcher)) as usize;
    if !sched::live::queue_delayed_work_on(TIMER_CPU, timer_work, raw, now, Duration::from_nanos(at.saturating_sub(now))) {
        // SAFETY: `raw` came from `Weak::into_raw` above and was not consumed.
        drop(unsafe { Weak::from_raw(raw as *const Watcher) });
        watch.watcher.timer_at.store(0, Ordering::Release);
        klog::write_raw(b"[AFD] deadline timer refused: delayed-work table full\n");
    }
}

/// Retire held operations whose deadline passed. # C: O(ops)
fn expire(socket: &Arc<NtSocket>, now: u64) -> bool {
    let due: Vec<(Queue, Arc<sched::nt_object::socket::SockOp>)> = socket.with(|inner| {
        [Queue::Read, Queue::Write, Queue::Accept, Queue::Connect, Queue::AcceptRecv, Queue::IfChange].into_iter()
            .flat_map(|queue| inner.q.get(queue).iter().filter(|op| op.deadline_ns != 0 && op.deadline_ns <= now)
                .map(move |op| (queue, Arc::clone(op))).collect::<Vec<_>>()).collect()
    });
    let any = !due.is_empty();
    for (queue, op) in due {
        op.request_cancel(op.deadline_status);
        if let Some(body) = op.take_to_retire() { socket.finish_op(queue, &op, body, op.cancel_status(), 0); }
    }
    any
}

/// Attempt the live operations of `queue` in order; `first_only` stops
/// after the first that is attempted. True when any retired. # Sleeps: may
pub(super) fn attempt_queue(socket: &Arc<NtSocket>, queue: Queue, first_only: bool) -> bool {
    let ops: Vec<Arc<sched::nt_object::socket::SockOp>> = socket.with(|inner| { inner.q.purge(); inner.q.get(queue).iter().cloned().collect() });
    let mut any = false;
    for op in ops {
        let Some(mut body) = op.take() else { continue };
        let outcome = if op.cancel_status() != 0 { Attempt::Done { status: op.cancel_status(), info: 0 } } else { body.attempt(socket) };
        match outcome {
            Attempt::Done { status, info } => { socket.finish_op(queue, &op, body, status, info); any = true; }
            Attempt::Detach => { op.put_back(body); socket.detach(queue, &op); any = true; }
            Attempt::Pending => {
                op.put_back(body);
                if op.cancel_status() != 0 {
                    if let Some(body) = op.take_to_retire() { socket.finish_op(queue, &op, body, op.cancel_status(), 0); any = true; }
                }
            }
        }
        if first_only { break; }
    }
    any
}

/// End every live operation of `queues` with `status`. # C: O(ops)
fn terminate(socket: &Arc<NtSocket>, queues: &[Queue], status: u32) -> bool {
    let live = socket.with(|inner| queues.iter().any(|queue| inner.q.has(*queue)));
    if live { socket.terminate(queues, status); }
    live
}

/// One pump pass; true when something changed that may let another pass
/// make progress. # Sleeps: may
fn pass(socket: &Arc<NtSocket>) -> bool {
    let now = timekeeper::monotonic_ns();
    let changed = expire(socket, now);
    let Some(file) = socket.native() else { return changed };
    shutdown_drained(socket, &file);
    let oobinline = native::oobinline(&file);
    let polls = poll::interest(socket);
    let interest = socket.with(|inner| {
        inner.q.purge();
        let queued = Queued { read: inner.q.has(Queue::Read), write: inner.q.has(Queue::Write),
            accept: inner.q.has(Queue::Accept), accept_recv: inner.q.has(Queue::AcceptRecv) };
        let polled = inner.st.poll_interest(polls, oobinline).unwrap_or(0);
        inner.st.interest(queued, polled)
    });
    let Some(interest) = interest else { return changed };
    let event = native::poll(&file) & (interest | POLL_ERR | POLL_HUP);
    if event == 0 { return changed; }
    changed | poll_event(socket, &file, event, now)
}

/// Host readiness `event` delivered to the socket: error absorption, state
/// transition, held operations, selected events, then polls. The pump's
/// passes and a poll request's issue scan both enter here. # Sleeps: may
pub(super) fn poll_event(socket: &Arc<NtSocket>, file: &vfs::FileRef, mut event: u32, now: u64) -> bool {
    let oobinline = native::oobinline(file);
    let mut changed = false;
    let mut error = 0;
    if event & (POLL_ERR | POLL_HUP) != 0 {
        let so_error = native::take_error(file);
        error = socket.with(|inner| inner.st.absorb_error(so_error, Some(&mut event)));
    }
    let peek = if socket.with(|inner| inner.st.needs_hangup_peek(event)) { Some(native::peek_one(file)) } else { None };
    let (prev, mut event) = socket.with(|inner| { let prev = inner.st.conn; (prev, inner.st.transition(event, peek, &mut error, now)) });
    changed |= dispatch_asyncs(socket, &mut event, error);
    let (set, messages, flags) = socket.with(|inner| {
        let (set, messages) = inner.st.dispatch_events(prev, event);
        (set.then(|| inner.st.event.clone()).flatten(), messages, inner.st.poll_flags(event, oobinline))
    });
    if let Some(select) = set { select.set(); }
    for message in messages { super::control::post_message(message); }
    poll::signal_socket(socket, flags, ntstatus(error));
    shutdown_drained(socket, file);
    changed
}

/// A send-side shutdown waiting for queued sends happens once they drain. # C: O(ops)
fn shutdown_drained(socket: &Arc<NtSocket>, file: &vfs::FileRef) {
    const SHUT_WR: u32 = 1;
    let due = socket.with(|inner| {
        let due = inner.st.wr_shutdown_pending && !inner.q.has(Queue::Write);
        if due { inner.st.wr_shutdown_pending = false; }
        due
    });
    if due { native::shutdown(file, SHUT_WR); }
}

/// Run the held operations host readiness `event` lets progress, removing
/// the readiness they consume; errors and resets end what can no longer
/// complete. True when an operation retired. # Sleeps: may
fn dispatch_asyncs(socket: &Arc<NtSocket>, event: &mut u32, error: i32) -> bool {
    let mut changed = false;
    if *event & (POLL_IN | POLL_PRI) != 0 {
        if socket.with(|inner| inner.q.has(Queue::Accept)) {
            changed |= attempt_queue(socket, Queue::Accept, true);
            *event &= !POLL_IN;
        }
        changed |= attempt_queue(socket, Queue::AcceptRecv, false);
    }
    if *event & POLL_OUT != 0 { changed |= attempt_queue(socket, Queue::Connect, true); }
    if *event & (POLL_IN | POLL_PRI) != 0 && socket.with(|inner| inner.q.has(Queue::Read)) {
        changed |= attempt_queue(socket, Queue::Read, false);
        *event &= !(POLL_IN | POLL_PRI);
    }
    if *event & POLL_OUT != 0 && socket.with(|inner| inner.q.has(Queue::Write)) {
        changed |= attempt_queue(socket, Queue::Write, false);
        *event &= !POLL_OUT;
    }
    if *event & (POLL_ERR | POLL_HUP) != 0 {
        let status = ntstatus(error);
        changed |= terminate(socket, &[Queue::Read, Queue::Write, Queue::Accept, Queue::AcceptRecv, Queue::Connect], status);
    }
    if socket.with(|inner| inner.st.reset) {
        changed |= terminate(socket, &[Queue::Read, Queue::Write, Queue::AcceptRecv], STATUS_CONNECTION_RESET);
    }
    changed
}

static POLL_TIMER_AT: AtomicU64 = AtomicU64::new(0);

fn poll_timer_work(_: usize) {
    POLL_TIMER_AT.store(0, Ordering::Release);
    arm_poll_timer(poll::expire(timekeeper::monotonic_ns()));
}

/// Arm the system-wide poll timeout timer for deadline `at` (0: none). # C: O(1)
pub(super) fn arm_poll_timer(at: u64) {
    if at == 0 { return; }
    let current = POLL_TIMER_AT.load(Ordering::Acquire);
    if current != 0 && current <= at { return; }
    POLL_TIMER_AT.store(at, Ordering::Release);
    let now = timekeeper::monotonic_ns();
    if !sched::live::queue_delayed_work_on(TIMER_CPU, poll_timer_work, 0, now, Duration::from_nanos(at.saturating_sub(now))) {
        POLL_TIMER_AT.store(0, Ordering::Release);
        klog::write_raw(b"[AFD] poll timer refused: delayed-work table full\n");
    }
}
