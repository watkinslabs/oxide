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
pub enum QueueFlagsError { Unknown, CallbackDataContext }

/// Admit only flag forms whose callback frame is owned by the native return
/// path; callback-data delivery needs a distinct Windows frame layout.
pub fn validate_queue_flags(flags: u32) -> Result<(), QueueFlagsError> {
    let known = QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC | QUEUE_USER_APC_CALLBACK_DATA_CONTEXT;
    if flags & !known != 0 { return Err(QueueFlagsError::Unknown); }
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

pub struct Queue {
    /// Queued records and the object owning each (`NO_OWNER` for none).
    records: Spinlock<VecDeque<(u64, Apc)>, TaskListClass>,
    delivery_requested: AtomicBool,
    /// Timers whose expiry queues an APC on this thread.
    timers: Spinlock<alloc::vec::Vec<Weak<crate::nt_object::NtTimer>>, TaskListClass>,
}

impl Queue {
    pub const fn new() -> Self {
        Self {
            records: Spinlock::new(VecDeque::new()),
            delivery_requested: AtomicBool::new(false),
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
        queue.push_back((NO_OWNER, apc));
        Ok(())
    }

    /// Queue `apc` owned by `owner`, replacing a record the same owner has
    /// still queued: one owner has at most one queued APC. # C: O(N_queued)
    pub fn push_owned(&self, owner: u64, apc: Apc) -> Result<(), Apc> {
        let mut queue = self.records.lock();
        if let Some(index) = queue.iter().position(|(held, _)| *held == owner) { queue.remove(index); }
        if queue.len() >= MAX_QUEUED || queue.try_reserve(1).is_err() { return Err(apc); }
        queue.push_back((owner, apc));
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
        queue.retain(|(held, _)| *held != owner);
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

    /// Remove the oldest APC at a user APC delivery point.
    pub fn pop(&self) -> Option<Apc> {
        let mut queue = self.records.lock();
        let apc = queue.pop_front().map(|(_, apc)| apc);
        if queue.is_empty() { self.delivery_requested.store(false, Ordering::Release); }
        apc
    }

    pub fn peek(&self) -> Option<Apc> {
        self.records.lock().front().map(|(_, apc)| *apc)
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
        self.records.lock().front().map(|(_, apc)| *apc)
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

    /// Queue `apc` on the pinned thread and wake it when it sleeps; `false`
    /// when its queue is full. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn queue(&self, apc: Apc) -> bool {
        if self.0.nt_apc_queue.push(apc).is_err() { return false; }
        crate::live::wake_if_sleeping(&self.0);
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
    fn queue_flags_reject_unowned_callback_frame_and_unknown_bits() {
        assert!(validate_queue_flags(0).is_ok());
        assert!(validate_queue_flags(QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC).is_ok());
        assert_eq!(validate_queue_flags(QUEUE_USER_APC_CALLBACK_DATA_CONTEXT),
            Err(QueueFlagsError::CallbackDataContext));
        assert_eq!(validate_queue_flags(0x8000_0000), Err(QueueFlagsError::Unknown));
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
