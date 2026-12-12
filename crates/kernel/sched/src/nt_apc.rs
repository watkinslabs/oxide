//! Per-thread native NT APC queue ownership.
//!
//! An APC is retained by its target thread until the NT user-return path
//! dequeues it.  Keeping this state on `Task` mirrors the ownership boundary
//! used by Wine's server thread object; syscall adapters only validate ABI
//! values and enqueue typed records here.

use alloc::collections::VecDeque;
use alloc::sync::Weak;
use core::sync::atomic::{AtomicBool, Ordering};

use sync::{Spinlock, TaskList as TaskListClass};

const MAX_QUEUED: usize = 4096;

/// Windows `NtQueueApcThreadEx2` flag values owned by the native APC path.
pub const QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC: u32 = 0x0000_0001;
pub const QUEUE_USER_APC_CALLBACK_DATA_CONTEXT: u32 = 0x0001_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueFlagsError { CallbackDataContext }

/// Admit only flag forms whose callback frame is owned by the native return
/// path; callback-data delivery needs a distinct Windows frame layout. Bits
/// other than the two defined ones carry no meaning and are ignored.
pub fn validate_queue_flags(flags: u32) -> Result<(), QueueFlagsError> {
    if flags & QUEUE_USER_APC_CALLBACK_DATA_CONTEXT != 0 { return Err(QueueFlagsError::CallbackDataContext); }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Apc {
    pub routine: u64,
    pub argument1: u64,
    pub argument2: u64,
    pub argument3: u64,
    pub flags: u32,
}

/// Owner of a record queued with no owning object.
const NO_OWNER: u64 = 0;

/// A user-APC reserve object: storage for one queued APC. While an APC
/// queued through it is still queued the reserve is bound, and a second
/// queue through it is refused.
pub struct ApcReserve { bound: AtomicBool }

impl ApcReserve {
    pub const fn new() -> Self { Self { bound: AtomicBool::new(false) } }
    /// Bind the reserve to one APC; `None` while another holds it. # C: O(1)
    pub fn try_bind(self: &alloc::sync::Arc<Self>) -> Option<ReserveBinding> {
        self.bound.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).ok()?;
        Some(ReserveBinding(alloc::sync::Arc::clone(self)))
    }
    /// Whether an APC holds the reserve. # C: O(1)
    pub fn is_bound(&self) -> bool { self.bound.load(Ordering::Acquire) }
}

impl Default for ApcReserve {
    fn default() -> Self { Self::new() }
}

/// One APC's hold on its reserve, released when the APC leaves its queue:
/// dequeued for delivery, or discarded with the thread.
pub struct ReserveBinding(alloc::sync::Arc<ApcReserve>);

impl Drop for ReserveBinding {
    fn drop(&mut self) { self.0.bound.store(false, Ordering::Release); }
}

/// One queued record: its owning object (`NO_OWNER` for none), the APC and
/// the reserve it holds.
struct Record { owner: u64, apc: Apc, _reserve: Option<ReserveBinding> }

pub struct Queue {
    /// Queued records in FIFO order.
    records: Spinlock<VecDeque<Record>, TaskListClass>,
    delivery_requested: AtomicBool,
    // Handle alerts coalesce independently of callbacks and address waits.
    user_alert: AtomicBool,
    kernel_alert: AtomicBool,
    /// Timers whose expiry queues an APC on this thread.
    timers: Spinlock<alloc::vec::Vec<Weak<crate::nt_object::NtTimer>>, TaskListClass>,
}

impl Queue {
    pub const fn new() -> Self {
        Self {
            records: Spinlock::new(VecDeque::new()),
            delivery_requested: AtomicBool::new(false),
            user_alert: AtomicBool::new(false),
            kernel_alert: AtomicBool::new(false),
            timers: Spinlock::new(alloc::vec::Vec::new()),
        }
    }

    /// Queue one APC, preserving FIFO order and applying the NT per-thread
    /// bounded-resource policy before mutating the queue.
    pub fn push(&self, apc: Apc) -> Result<(), Apc> {
        let mut queue = self.records.lock();
        if queue.len() >= MAX_QUEUED || queue.try_reserve(1).is_err() {
            return Err(apc);
        }
        queue.push_back(Record { owner: NO_OWNER, apc, _reserve: None });
        Ok(())
    }

    /// Queue `apc` holding `reserve`, which is released when the record
    /// leaves the queue; a refused push releases it at once. # C: O(1)
    pub fn push_reserved(&self, apc: Apc, reserve: ReserveBinding) -> Result<(), Apc> {
        let mut queue = self.records.lock();
        if queue.len() >= MAX_QUEUED || queue.try_reserve(1).is_err() { return Err(apc); }
        queue.push_back(Record { owner: NO_OWNER, apc, _reserve: Some(reserve) });
        Ok(())
    }

    /// Queue `apc` owned by `owner`, replacing a record the same owner has
    /// still queued: one owner has at most one queued APC. # C: O(N_queued)
    pub fn push_owned(&self, owner: u64, apc: Apc) -> Result<(), Apc> {
        let mut queue = self.records.lock();
        if let Some(index) = queue.iter().position(|record| record.owner == owner) { queue.remove(index); }
        if queue.len() >= MAX_QUEUED || queue.try_reserve(1).is_err() { return Err(apc); }
        queue.push_back(Record { owner, apc, _reserve: None });
        Ok(())
    }

    /// Register a timer whose expiry queues an APC on this thread. # C: O(N_timers)
    pub fn add_timer(&self, timer: Weak<crate::nt_object::NtTimer>) {
        let mut timers = self.timers.lock();
        timers.retain(|held| held.strong_count() != 0 && !Weak::ptr_eq(held, &timer));
        timers.push(timer);
    }

    /// Forget timer `owner` and the APC it still has queued. # C: O(N_queued + N_timers)
    pub fn remove_timer(&self, owner: u64) {
        self.timers.lock().retain(|held| held.upgrade().is_some_and(|timer| timer.apc_owner() != owner));
        let mut queue = self.records.lock();
        queue.retain(|record| record.owner != owner);
        if queue.is_empty() { self.delivery_requested.store(false, Ordering::Release); }
    }

    /// Queue the APC of every registered timer expired by `now_ns`. # C: O(N_timers)
    pub fn poll_timers(&self, now_ns: u64) {
        if now_ns == 0 { return; }
        let timers: alloc::vec::Vec<_> = self.timers.lock().iter().filter_map(Weak::upgrade).collect();
        for timer in timers {
            if let Some(apc) = timer.take_apc(now_ns) { let _ = self.push_owned(timer.apc_owner(), apc); }
        }
    }

    /// Earliest expiry of a registered timer that will queue an APC. # C: O(N_timers)
    pub fn next_timer_due(&self) -> Option<u64> {
        let timers: alloc::vec::Vec<_> = self.timers.lock().iter().filter_map(Weak::upgrade).collect();
        timers.iter().filter_map(|timer| timer.apc_deadline()).min()
    }

    /// Whether an alertable wait at `now_ns` finds a user APC, timer expiry
    /// APCs included. # C: O(N_timers)
    pub fn alertable_pending(&self, now_ns: u64) -> bool {
        self.poll_timers(now_ns);
        !self.is_empty()
    }

    /// Observe without consuming. A racing object grant takes precedence. # C: O(N_timers)
    pub fn wait_pending(&self, now_ns: u64) -> bool {
        self.user_alert.load(Ordering::Acquire) || self.alertable_pending(now_ns)
            || self.kernel_alert.load(Ordering::Acquire)
    }

    /// NtTestAlert consumes only the current user-mode alert. # C: O(1)
    pub fn take_user_alert(&self) -> bool { self.user_alert.swap(false, Ordering::AcqRel) }

    /// Called only by the waiting thread after wait_pending wins. User
    /// alerts precede callbacks, callbacks precede resume alerts. # C: O(1)
    pub fn take_wait_alert(&self) -> bool {
        self.take_user_alert() || (self.is_empty() && self.kernel_alert.swap(false, Ordering::AcqRel))
    }

    /// Remove the oldest APC at a user APC delivery point.
    pub fn pop(&self) -> Option<Apc> {
        let mut queue = self.records.lock();
        let apc = queue.pop_front().map(|record| record.apc);
        if queue.is_empty() { self.delivery_requested.store(false, Ordering::Release); }
        apc
    }

    pub fn peek(&self) -> Option<Apc> {
        self.records.lock().front().map(|record| record.apc)
    }

    pub fn len(&self) -> usize {
        self.records.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Observe queued records without arming user-return delivery, timer
    /// expiry APCs due now included. # C: O(N_timers)
    pub fn has_pending(&self) -> bool { self.alertable_pending(timekeeper::monotonic_ns()) }

    /// Mark APCs already queued on this thread as deliverable by the next
    /// return-to-user pass. A request against an empty queue does not arm a
    /// future APC; a later enqueue needs its own alertable delivery point.
    pub fn request_delivery(&self) -> bool {
        self.poll_timers(timekeeper::monotonic_ns());
        let queued = !self.records.lock().is_empty();
        self.delivery_requested.store(queued, Ordering::Release);
        queued
    }

    pub fn delivery_pending(&self) -> bool {
        self.delivery_requested.load(Ordering::Acquire) && !self.records.lock().is_empty()
    }

    pub fn peek_deliverable(&self) -> Option<Apc> {
        if !self.delivery_requested.load(Ordering::Acquire) { return None; }
        self.records.lock().front().map(|record| record.apc)
    }
}

impl Default for Queue {
    fn default() -> Self { Self::new() }
}

/// The thread an asynchronous operation reports its completion APC to,
/// held by reference from issue to completion. A thread id is never
/// re-resolved: after the issuer exits its id may name an unrelated thread,
/// possibly in another process, which would run the issuer's routine
/// address in its own address space. A completion for an exited issuer
/// lands on the dead thread's queue and is never delivered.
pub struct ApcThread(alloc::sync::Arc<crate::Task>);

impl ApcThread {
    /// Pin `task` as the APC target. # C: O(1)
    pub fn new(task: alloc::sync::Arc<crate::Task>) -> Self { Self(task) }

    /// Alert a user-mode wait on this thread. # C: O(N_cpus + log N)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn alert(&self) {
        self.0.nt_apc_queue.user_alert.store(true, Ordering::Release);
        crate::live::ttwu::wake_user_apc(self.0.clone());
    }

    /// Publish a kernel-mode alert before releasing a suspension level.
    /// A suspended sleeper records a deferred wake until the final resume.
    /// # C: O(queue + N_cpus)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn alert_resume(&self) -> u32 {
        self.0.nt_apc_queue.kernel_alert.store(true, Ordering::Release);
        crate::live::ttwu::wake_user_apc(self.0.clone());
        crate::live::nt_suspend::resume_thread(&self.0)
    }

    /// Queue `apc` on the pinned thread and wake an alertable wait; `false`
    /// when its queue is full. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn queue(&self, apc: Apc) -> bool {
        self.queue_with_reserve(apc, None)
    }

    /// Publish the callback before trying to claim its target's wait. # C: O(N_cpus + log N)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn queue_with_reserve(&self, apc: Apc, binding: Option<ReserveBinding>) -> bool {
        let result = match binding {
            Some(binding) => self.0.nt_apc_queue.push_reserved(apc, binding),
            None => self.0.nt_apc_queue.push(apc),
        };
        if result.is_err() { return false; }
        crate::live::ttwu::wake_user_apc(self.0.clone());
        true
    }
}

#[cfg(test)]
#[path = "tests/nt_apc_thread.rs"]
mod thread_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_is_fifo_and_retains_all_callback_arguments() {
        let queue = Queue::new();
        let first = Apc { routine: 1, argument1: 2, argument2: 3, argument3: 4, flags: 5 };
        let second = Apc { routine: 6, argument1: 7, argument2: 8, argument3: 9, flags: 10 };
        assert!(queue.push(first).is_ok());
        assert!(queue.push(second).is_ok());
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.pop(), Some(first));
        assert_eq!(queue.pop(), Some(second));
        assert!(queue.is_empty());
    }

    #[test]
    fn queued_callbacks_require_an_alertable_delivery_point() {
        let queue = Queue::new();
        let first = Apc { routine: 1, argument1: 2, argument2: 3, argument3: 4, flags: 5 };
        assert!(!queue.request_delivery());
        assert!(queue.push(first).is_ok());
        assert!(!queue.delivery_pending());
        assert_eq!(queue.peek_deliverable(), None);
        assert!(queue.request_delivery());
        assert!(queue.delivery_pending());
        assert_eq!(queue.peek_deliverable(), Some(first));
        assert_eq!(queue.pop(), Some(first));
        assert!(!queue.delivery_pending());
    }

    #[test]
    fn alertable_observation_does_not_consume_target_owned_record() {
        let queue = Queue::new();
        let apc = Apc { routine: 0x1000, argument1: 11, argument2: 12, argument3: 13, flags: 0 };
        assert!(queue.push(apc).is_ok());
        assert!(queue.has_pending());
        assert!(queue.request_delivery());
        assert_eq!(queue.peek_deliverable(), Some(apc));
        assert_eq!(queue.len(), 1, "only the return dispatcher may dequeue");
    }

    #[test]
    fn queue_flags_reject_the_unowned_callback_frame_and_ignore_undefined_bits() {
        assert!(validate_queue_flags(0).is_ok());
        assert!(validate_queue_flags(QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC).is_ok());
        assert_eq!(validate_queue_flags(QUEUE_USER_APC_CALLBACK_DATA_CONTEXT),
            Err(QueueFlagsError::CallbackDataContext));
        assert!(validate_queue_flags(0x8000_0002).is_ok(), "undefined bits carry no meaning");
    }

    /// A reserve holds one queued APC: bound while queued, free again once
    /// the record is dequeued for delivery or discarded with its queue.
    #[test]
    fn a_reserve_is_bound_while_its_apc_is_queued() {
        let reserve = alloc::sync::Arc::new(ApcReserve::new());
        let queue = Queue::new();
        let apc = Apc { routine: 1, argument1: 0x1234, argument2: 0x5678, argument3: 0xdead_beef, flags: 0 };
        let binding = reserve.try_bind().expect("a fresh reserve binds");
        assert!(reserve.try_bind().is_none(), "a bound reserve refuses a second APC");
        assert!(queue.push_reserved(apc, binding).is_ok());
        assert!(reserve.is_bound());
        assert_eq!(queue.pop(), Some(apc));
        assert!(!reserve.is_bound(), "dequeued for delivery releases it");
        let again = Queue::new();
        assert!(again.push_reserved(apc, reserve.try_bind().unwrap()).is_ok());
        drop(again);
        assert!(!reserve.is_bound(), "a discarded queue releases it");
    }

    #[test]
    fn threadpool_callback_preserves_context_and_wait_result() {
        let queue = Queue::new();
        let callback = Apc { routine: 0x1000, argument1: 0xfeed, argument2: 0,
            argument3: 0, flags: 0 };
        assert!(queue.push(callback).is_ok());
        assert!(queue.request_delivery());
        assert_eq!(queue.peek_deliverable(), Some(callback));
        assert_eq!(queue.pop().unwrap().argument1, 0xfeed);
    }
}
