//! Thread queue waiters. Each thread's queue owns the one list its message
//! waits park on, with the wake and changed masks its last wait set. A change
//! of classes `bits` on a queue signals it when `bits` meet those masks; the
//! window-state lock's release wakes the signalled lists, so a change wakes
//! the target thread only, never another queue's waiter.
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use sched::live::WaitList;
use super::{MessageQueue, WindowManager};

/// Classes a retrieval wait (GetMessage and the modal loops) answers to:
/// every class that can put a message in front of it.
pub const RETRIEVAL_CLASSES: u32 = super::queue_status::QS_ALLINPUT | super::queue_status::QS_ALLPOSTMESSAGE;

/// Some queue was signalled since the last [`take_pending`]. Every window
/// state mutation runs under the GUI lock, whose release reads this.
static PENDING: AtomicBool = AtomicBool::new(false);

/// One queue's waiter record.
#[derive(Default)]
pub(super) struct QueueWait {
    list: Arc<WaitList>,
    /// Classes whose queued presence satisfies the current wait.
    wake_mask: u32,
    /// Classes whose arrival satisfies the current wait.
    changed_mask: u32,
    /// A change met the masks since the last [`WindowManager::take_signalled`].
    signalled: bool,
}

/// Whether a change of classes `bits` can satisfy a wait whose masks are
/// `wake_mask` and `changed_mask`: a newly set class is the only thing that
/// can turn the wait's status from clear to set. # C: O(1)
pub const fn signals(bits: u32, wake_mask: u32, changed_mask: u32) -> bool { bits & (wake_mask | changed_mask) != 0 }

impl MessageQueue {
    /// Set arrival classes `bits` and signal the queue's waiter. # C: O(1)
    pub(super) fn set_bits(&mut self, bits: u32) { self.changed |= bits; self.signal(bits); }
    /// A change of classes `bits` that queues no message. # C: O(1)
    pub(super) fn signal(&mut self, bits: u32) {
        if !signals(bits, self.wait.wake_mask, self.wait.changed_mask) { return; }
        self.wait.signalled = true;
        PENDING.store(true, Ordering::Release);
    }
}

impl WindowManager {
    /// Begin a message wait of thread `tid`: record the classes that satisfy
    /// it and answer its queue's wait list, creating the queue as the wait's
    /// first use. A change racing this call is seen by the caller's predicate
    /// after it parks. # C: O(N_queues)
    pub fn queue_wait(&mut self, tid: u64, wake_mask: u32, changed_mask: u32) -> Arc<WaitList> {
        if self.queues.iter().all(|(owner, _)| *owner != tid) { self.queues.push((tid, self.new_queue())); }
        let Some((_, queue)) = self.queues.iter_mut().find(|(owner, _)| *owner == tid) else { return Arc::new(WaitList::new()); };
        queue.wait.wake_mask = wake_mask;
        queue.wait.changed_mask = changed_mask;
        Arc::clone(&queue.wait.list)
    }
    /// A change of classes `bits` on thread `tid`'s queue that queues no
    /// message: sent work, a timer armed, paint made visible. A thread with
    /// no queue has no waiter. # C: O(N_queues)
    pub fn signal_queue(&mut self, tid: u64, bits: u32) {
        if let Some((_, queue)) = self.queues.iter_mut().find(|(owner, _)| *owner == tid) { queue.signal(bits); }
    }
    /// Lists of the queues signalled since the last call, each once.
    /// # C: O(N_queues)
    pub fn take_signalled(&mut self) -> Vec<Arc<WaitList>> {
        let mut lists = Vec::new();
        for (_, queue) in self.queues.iter_mut().filter(|(_, queue)| queue.wait.signalled) {
            // A list that cannot be recorded stays signalled for the next release.
            if lists.try_reserve(1).is_err() { PENDING.store(true, Ordering::Release); break; }
            queue.wait.signalled = false;
            lists.push(Arc::clone(&queue.wait.list));
        }
        lists
    }
}

/// Whether any queue was signalled since the last call; clears the mark.
/// # C: O(1)
pub fn take_pending() -> bool { PENDING.swap(false, Ordering::AcqRel) }

#[cfg(test)]
#[path = "tests/queue_wait.rs"]
mod tests;
