//! NT I/O completion-port queue.

extern crate alloc;

use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;
use sync::{Spinlock, TaskList as TaskListClass};

/// One completion notification retained until an NT thread removes it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtCompletionPacket {
    pub key: u64,
    pub overlapped: u64,
    pub status: u32,
    pub information: u64,
}

/// Queue-backed NT completion port. # C: O(1) post, O(N) wake
pub struct NtCompletionPort {
    packets: Spinlock<VecDeque<NtCompletionPacket>, TaskListClass>,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    waiters: WaitList,
    concurrency: u32,
    /// Bumped when the port's last handle closes; a remover that began in
    /// an earlier epoch and finds no packet is abandoned.
    close_epoch: AtomicU64,
}

/// Why a remover's wait ended.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PortWait { Ready, Abandoned, TimedOut, Interrupted }

impl NtCompletionPort {
    pub fn new(concurrency: u32) -> Self {
        Self { packets: Spinlock::new(VecDeque::new()),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            waiters: WaitList::new(), concurrency, close_epoch: AtomicU64::new(0) }
    }

    pub fn post(&self, packet: NtCompletionPacket) {
        self.packets.lock().push_back(packet);
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.waiters.wake_one();
    }

    pub fn try_remove(&self) -> Option<NtCompletionPacket> { self.packets.lock().pop_front() }

    pub fn is_signaled(&self) -> bool { !self.packets.lock().is_empty() }

    pub fn concurrency(&self) -> u32 { self.concurrency }

    /// Epoch a remover captures before it first looks for a packet. # C: O(1)
    pub fn epoch(&self) -> u64 { self.close_epoch.load(Ordering::Acquire) }

    /// Whether the last handle closed since `epoch`. # C: O(1)
    pub fn abandoned_since(&self, epoch: u64) -> bool { self.epoch() != epoch }

    /// The port's last handle closed: every remover blocked on it is woken
    /// and, finding no packet, reports an abandoned wait. # C: O(N waiters)
    pub fn last_handle_closed(&self) {
        self.close_epoch.fetch_add(1, Ordering::AcqRel);
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.waiters.wake_all();
    }

    /// Sleep until a packet is available, the last handle closes after
    /// `epoch`, or the deadline expires.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait(&self, epoch: u64, deadline_ns: u64, now: impl Fn() -> u64) -> PortWait {
        // SAFETY: caller is process context and the queue predicate owns no
        // caller lock while the scheduler parks the current task.
        let outcome = unsafe { crate::live::wait_event_interruptible_until(&self.waiters, deadline_ns, now,
            || self.is_signaled() || self.abandoned_since(epoch)) };
        if self.is_signaled() { return PortWait::Ready; }
        if self.abandoned_since(epoch) { return PortWait::Abandoned; }
        match outcome { crate::WaitOutcome::TimedOut => PortWait::TimedOut, crate::WaitOutcome::Interrupted => PortWait::Interrupted, _ => PortWait::Ready }
    }
}

#[cfg(test)]
#[path = "completion_tests.rs"]
mod tests;
