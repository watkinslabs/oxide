//! One Windows socket object: its Windows-side state, the host socket it
//! wraps and the operations held until the socket is ready.
//!
//! An operation is queued as a `SockOp`. The socket owner's pump attempts
//! queued operations when the host socket's readiness changes; an attempt
//! takes the body out of its cell and runs without any socket lock, so a
//! cancellation that finds the body taken only marks the operation and the
//! pump retires it after the attempt.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use sync::{Spinlock, TaskList as SockLock};
use super::state::SockState;
use super::uapi::STATUS_CANCELLED;
use crate::nt_object::{IoCancel, IoOwner};

static NEXT_OP: AtomicU64 = AtomicU64::new(1);

/// Outcome of one attempt of a held operation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Attempt {
    /// Not ready; stays queued.
    Pending,
    /// Retires with this result.
    Done { status: u32, info: u64 },
    /// Leaves this socket's queue, still held on another socket's.
    Detach,
}

/// The work of one held operation; implemented by the socket I/O owner.
pub trait SockAsync: Send {
    /// Perform the operation against `socket`. Process context, no socket
    /// lock held. # Sleeps: may (user-memory writes)
    fn attempt(&mut self, socket: &Arc<NtSocket>) -> Attempt;
    /// Report the final result to the issuer. No socket lock held.
    fn finish(self: Box<Self>, status: u32, info: u64);
}

/// One held operation: identity, cancellation scope, deadline and body.
pub struct SockOp {
    pub id: u64,
    pub owner: IoOwner,
    /// Monotonic expiry (0: none) and the status the operation ends with then.
    pub deadline_ns: u64,
    pub deadline_status: u32,
    cancelled: AtomicU32,
    retired: AtomicBool,
    body: Spinlock<Option<Box<dyn SockAsync>>, SockLock>,
}

impl SockOp {
    pub fn new(owner: IoOwner, deadline_ns: u64, deadline_status: u32, body: Box<dyn SockAsync>) -> Arc<Self> {
        Arc::new(Self { id: NEXT_OP.fetch_add(1, Ordering::Relaxed), owner, deadline_ns, deadline_status,
            cancelled: AtomicU32::new(0), retired: AtomicBool::new(false), body: Spinlock::new(Some(body)) })
    }
    /// Take the body for an attempt; `None` once retired or taken. # C: O(1)
    pub fn take(&self) -> Option<Box<dyn SockAsync>> { self.body.lock().take() }
    /// Take the body to retire it; later takes and attempts see it retired. # C: O(1)
    pub fn take_to_retire(&self) -> Option<Box<dyn SockAsync>> {
        let mut body = self.body.lock();
        let taken = body.take();
        if taken.is_some() { self.retired.store(true, Ordering::Release); }
        taken
    }
    /// Whether the operation has been retired. # C: O(1)
    pub fn is_retired(&self) -> bool { self.retired.load(Ordering::Acquire) }
    /// Return the body after an attempt that stays pending. # C: O(1)
    pub fn put_back(&self, body: Box<dyn SockAsync>) { *self.body.lock() = Some(body); }
    /// Status a cancellation asked this operation to end with; 0 none. # C: O(1)
    pub fn cancel_status(&self) -> u32 { self.cancelled.load(Ordering::Acquire) }
    /// Ask the operation to end with `status`; the first request wins. # C: O(1)
    pub fn request_cancel(&self, status: u32) {
        let _ = self.cancelled.compare_exchange(0, status, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// Which queue of a socket an operation waits in.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Queue { Read, Write, Accept, Connect, AcceptRecv, IfChange }

/// The operations a socket holds, in issue order per queue.
#[derive(Default)]
pub struct SockQueues {
    pub read: VecDeque<Arc<SockOp>>,
    pub write: VecDeque<Arc<SockOp>>,
    pub accept: VecDeque<Arc<SockOp>>,
    pub connect: VecDeque<Arc<SockOp>>,
    /// Accept-into requests that accepted onto this socket and wait to receive.
    pub accept_recv: VecDeque<Arc<SockOp>>,
    pub ifchange: VecDeque<Arc<SockOp>>,
}

impl SockQueues {
    pub fn get(&self, queue: Queue) -> &VecDeque<Arc<SockOp>> {
        match queue { Queue::Read => &self.read, Queue::Write => &self.write, Queue::Accept => &self.accept,
            Queue::Connect => &self.connect, Queue::AcceptRecv => &self.accept_recv, Queue::IfChange => &self.ifchange }
    }
    pub fn get_mut(&mut self, queue: Queue) -> &mut VecDeque<Arc<SockOp>> {
        match queue { Queue::Read => &mut self.read, Queue::Write => &mut self.write, Queue::Accept => &mut self.accept,
            Queue::Connect => &mut self.connect, Queue::AcceptRecv => &mut self.accept_recv, Queue::IfChange => &mut self.ifchange }
    }
    /// Remove operation `id` from `queue`; true when it was held. # C: O(ops)
    pub fn remove(&mut self, queue: Queue, id: u64) -> bool {
        let list = self.get_mut(queue);
        let before = list.len();
        list.retain(|op| op.id != id);
        list.len() != before
    }
    /// Drop retired operations an other socket's retirement left here. # C: O(ops)
    pub fn purge(&mut self) {
        for queue in [Queue::Read, Queue::Write, Queue::Accept, Queue::Connect, Queue::AcceptRecv, Queue::IfChange] {
            self.get_mut(queue).retain(|op| !op.is_retired());
        }
    }
    /// Whether `queue` holds a live operation. # C: O(ops)
    pub fn has(&self, queue: Queue) -> bool { self.get(queue).iter().any(|op| !op.is_retired()) }
    fn all(&self) -> impl Iterator<Item = (Queue, &Arc<SockOp>)> {
        [Queue::Read, Queue::Write, Queue::Accept, Queue::Connect, Queue::AcceptRecv, Queue::IfChange].into_iter()
            .flat_map(move |queue| self.get(queue).iter().map(move |op| (queue, op)))
    }
    /// Earliest operation deadline (0: none). # C: O(ops)
    pub fn earliest_deadline(&self) -> u64 {
        self.all().map(|(_, op)| op.deadline_ns).filter(|at| *at != 0).min().unwrap_or(0)
    }
}

/// State and queues under one lock.
pub struct SockInner { pub st: SockState, pub q: SockQueues }

/// Pump states: idle, running, running with a rerun requested.
const PUMP_IDLE: u8 = 0;
const PUMP_RUNNING: u8 = 1;
const PUMP_RERUN: u8 = 2;

/// A Windows socket object.
pub struct NtSocket {
    inner: Spinlock<SockInner, SockLock>,
    /// The host socket; `None` until created, replaced by an accept-into.
    native: Spinlock<Option<vfs::FileRef>, SockLock>,
    /// Open options of the handle's file (`FILE_SYNCHRONOUS_IO_*`).
    pub options: AtomicU32,
    pump: AtomicU8,
    /// Socket a deferred accept hands out next (`IOCTL_AFD_WINE_DEFER`).
    pub deferred: Spinlock<Option<Arc<super::super::NtObject>>, SockLock>,
    /// A deferred pump is queued and has not started.
    pub work_queued: AtomicBool,
    /// Host readiness subscription owned by the socket I/O owner.
    pub watch: Spinlock<Option<Box<dyn core::any::Any + Send + Sync>>, SockLock>,
    /// TCP addresses this socket holds in the reuse registry.
    pub bound: Spinlock<Vec<super::bound::BoundAddr>, SockLock>,
    /// The poll request this socket's exclusive polls defer to (0: none).
    pub main_poll: AtomicU64,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub waiters: crate::live::WaitList,
}

impl NtSocket {
    pub fn new(options: u32) -> Arc<Self> {
        Arc::new(Self { inner: Spinlock::new(SockInner { st: SockState::new(), q: SockQueues::default() }),
            native: Spinlock::new(None), options: AtomicU32::new(options), pump: AtomicU8::new(PUMP_IDLE),
            deferred: Spinlock::new(None), work_queued: AtomicBool::new(false), watch: Spinlock::new(None), bound: Spinlock::new(Vec::new()), main_poll: AtomicU64::new(0),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] waiters: crate::live::WaitList::new() })
    }

    /// Run `f` over state and queues under the socket lock. # C: O(f)
    pub fn with<R>(&self, f: impl FnOnce(&mut SockInner) -> R) -> R { f(&mut self.inner.lock()) }

    /// The host socket, when created. # C: O(1)
    pub fn native(&self) -> Option<vfs::FileRef> { self.native.lock().clone() }
    /// Install the host socket, returning the one it replaces. # C: O(1)
    pub fn set_native(&self, file: vfs::FileRef) -> Option<vfs::FileRef> { self.native.lock().replace(file) }

    /// Claim the pump; false when another pump runs (it will run again). # C: O(1)
    pub fn pump_begin(&self) -> bool {
        match self.pump.compare_exchange(PUMP_IDLE, PUMP_RUNNING, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => true,
            Err(_) => { self.pump.store(PUMP_RERUN, Ordering::Release); false }
        }
    }
    /// Release the pump; true when a rerun was requested meanwhile and the
    /// caller keeps the pump for another pass. # C: O(1)
    pub fn pump_end(&self) -> bool {
        if self.pump.compare_exchange(PUMP_RUNNING, PUMP_IDLE, Ordering::AcqRel, Ordering::Acquire).is_ok() { return false; }
        self.pump.store(PUMP_RUNNING, Ordering::Release);
        true
    }

    /// Remove `op` from `queue` without retiring it. # C: O(ops)
    pub fn detach(&self, queue: Queue, op: &SockOp) { self.inner.lock().q.remove(queue, op.id); }

    /// Queue `op` on `queue`. # C: O(1)
    pub fn queue(&self, queue: Queue, op: Arc<SockOp>) { self.inner.lock().q.get_mut(queue).push_back(op); }

    /// Retire every operation in `scope` with `status`; true when any matched.
    /// An operation being attempted is marked and retired by its pump. # C: O(ops)
    pub fn cancel(&self, scope: IoCancel, status: u32) -> bool {
        self.cancel_where(status, |op| scope.matches(op.owner))
    }

    /// Retire every held operation of `queues` with `status`. # C: O(ops)
    pub fn terminate(&self, queues: &[Queue], status: u32) {
        let mut held = Vec::new();
        {
            let inner = self.inner.lock();
            for queue in queues {
                for op in inner.q.get(*queue).iter() { held.push((*queue, Arc::clone(op))); }
            }
        }
        self.retire(held, status);
    }

    fn cancel_where(&self, status: u32, mut matches: impl FnMut(&SockOp) -> bool) -> bool {
        let held: Vec<(Queue, Arc<SockOp>)> = {
            let inner = self.inner.lock();
            inner.q.all().filter(|(_, op)| matches(op)).map(|(queue, op)| (queue, Arc::clone(op))).collect()
        };
        let any = !held.is_empty();
        self.retire(held, status);
        any
    }

    /// Retire `op` whose body the caller took for an attempt that finished
    /// (or that a cancellation marked meanwhile): it leaves `queue`, reports
    /// `status`/`info`, and blocked issuers wake. # C: O(ops)
    pub fn finish_op(&self, queue: Queue, op: &SockOp, body: Box<dyn SockAsync>, status: u32, info: u64) {
        op.retired.store(true, Ordering::Release);
        self.inner.lock().q.remove(queue, op.id);
        body.finish(status, info);
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] self.waiters.wake_all();
    }

    /// Mark each operation and finish those not being attempted. # C: O(ops)
    fn retire(&self, held: Vec<(Queue, Arc<SockOp>)>, status: u32) {
        for (queue, op) in held {
            op.request_cancel(status);
            let Some(body) = op.take_to_retire() else { continue };
            self.inner.lock().q.remove(queue, op.id);
            body.finish(op.cancel_status(), 0);
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] self.waiters.wake_all();
        }
    }
}

impl Drop for NtSocket {
    fn drop(&mut self) { super::bound::release(&core::mem::take(&mut *self.bound.lock())); }
}

#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
impl NtSocket {
    /// Block until `done` holds, until `deadline_ns` (0: never) passes, or,
    /// when `apc` is given, until a user APC is queued; only a fatal signal
    /// otherwise ends the wait. Retirement wakes `waiters`. # Sleeps: yes
    /// # Safety: process context holding no socket lock.
    pub unsafe fn wait_retired(&self, mut done: impl FnMut() -> bool, apc: Option<&crate::nt_apc::Queue>,
                               deadline_ns: u64) -> crate::nt_object::NtPipeRetirement {
        use crate::nt_object::NtPipeRetirement as Retirement;
        let mut alerted = false;
        // SAFETY: the caller is process context holding no socket lock;
        // retirement wakes `waiters` after its locks are released.
        let outcome = unsafe { crate::live::wait_event::wait_nt(&self.waiters, crate::WaitState::Killable, apc.is_some(), deadline_ns, timekeeper::monotonic_ns, || {
            if done() { return true; }
            alerted = apc.is_some_and(|queue| queue.wait_pending(timekeeper::monotonic_ns()));
            alerted
        }) };
        match outcome {
            crate::WaitOutcome::Ready if alerted && !done() => {
                if apc.is_some_and(|queue| queue.take_wait_alert()) { Retirement::Alerted } else { Retirement::UserApc }
            }
            crate::WaitOutcome::Ready => Retirement::Retired,
            crate::WaitOutcome::TimedOut => Retirement::TimedOut,
            crate::WaitOutcome::Interrupted => Retirement::Killed,
        }
    }
}

/// Cancellation status a last-handle close gives connect and accept requests.
pub const CLOSE_CANCEL_STATUS: u32 = STATUS_CANCELLED;
