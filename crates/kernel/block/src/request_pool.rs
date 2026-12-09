//! Per-queue request storage reused across requests.
//!
//! The blk-mq shape: storage a driver needs per in-flight request is set up
//! with the hardware queue and returns to that queue when the request
//! completes; completion never releases it to the page allocator. Completion
//! runs in the BlockIo softirq, where a release takes the global PMM lock with
//! interrupts masked and waits out any holder on another CPU (KI-2269: 75 ms).
//! The pool fills lazily, one entry per request concurrency the queue has
//! seen, and retains at most the queue depth.

use alloc::vec::Vec;

/// Retired per-request storage of one hardware queue. The owner holds it
/// under the queue lock its submission and completion paths already take.
pub struct RequestPool<T> {
    spare: Vec<T>,
}

impl<T> RequestPool<T> {
    /// # C: O(1)
    pub const fn new() -> Self { Self { spare: Vec::new() } }

    /// Storage retired by an earlier request, if any. # C: O(1)
    pub fn take(&mut self) -> Option<T> { self.spare.pop() }

    /// Retire `item` for the next request. Returns it back when the pool
    /// already holds `depth` entries; the caller then releases it.
    /// # C: O(1) amortised
    pub fn put(&mut self, item: T, depth: usize) -> Option<T> {
        if self.spare.len() >= depth { return Some(item); }
        self.spare.push(item);
        None
    }

    /// Every retained entry, for release at queue teardown. # C: O(1)
    pub fn take_all(&mut self) -> Vec<T> { core::mem::take(&mut self.spare) }

    /// # C: O(1)
    pub fn len(&self) -> usize { self.spare.len() }

    /// # C: O(1)
    pub fn is_empty(&self) -> bool { self.spare.is_empty() }
}

impl<T> Default for RequestPool<T> {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
#[path = "tests/request_pool.rs"]
mod tests;
