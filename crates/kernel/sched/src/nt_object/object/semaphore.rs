//! Native NT counting semaphore.

use core::sync::atomic::Ordering;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::live::WaitList;

/// Native counting semaphore state backed by the scheduler wait primitive.
pub struct NtSemaphore {
    count: core::sync::atomic::AtomicU32,
    maximum: u32,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    waiters: WaitList,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub(in crate::nt_object) blocks: crate::nt_object::WaitBlocks,
}

impl NtSemaphore {
    pub(super) fn new(initial: u32, maximum: u32) -> Self {
        Self { count: core::sync::atomic::AtomicU32::new(initial), maximum,
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            waiters: WaitList::new(),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            blocks: crate::nt_object::WaitBlocks::new() }
    }

    /// Consume one permit without sleeping. # C: O(1)
    pub fn try_wait(&self) -> bool { let _g = crate::nt_object::dispatcher::lock(); self.try_wait_locked() }

    pub(in crate::nt_object) fn try_wait_locked(&self) -> bool {
        let mut current = self.count.load(Ordering::Acquire);
        while current != 0 {
            match self.count.compare_exchange_weak(current, current - 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(next) => current = next,
            }
        }
        false
    }

    /// Read whether at least one permit is available. # C: O(1)
    pub fn is_signaled(&self) -> bool { self.count.load(Ordering::Acquire) != 0 }

    /// Return current and maximum permit counts for NT queries. # C: O(1)
    pub fn counts(&self) -> (u32, u32) { (self.count.load(Ordering::Acquire), self.maximum) }

    /// Release permits and return the previous count, or `None` on overflow. # C: O(1)
    pub fn release(&self, count: u32) -> Option<u32> {
        if count == 0 { return None; }
        let mut current = self.count.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(count)?;
            if next > self.maximum { return None; }
            match self.count.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
                    { self.waiters.wake_all(); self.blocks.wake(); }
                    return Some(current);
                }
                Err(value) => current = value,
            }
        }
    }

    /// Wait for and consume one permit. # C: O(N_wakeups)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait(&self, deadline_ns: u64, now: impl Fn() -> u64) -> crate::WaitOutcome {
        // SAFETY: caller supplies process context and this predicate owns no external lock.
        unsafe { crate::live::wait_event_interruptible_until(&self.waiters, deadline_ns, now, || self.try_wait()) }
    }

    /// Alertable semaphore wait with a distinct native APC outcome. # C: O(N_wakeups)
    /// # SAFETY: caller is process context and owns no semaphore/wait-list lock.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_alertable(&self, deadline_ns: u64, now: impl Fn() -> u64,
                                 apc: impl FnMut() -> bool) -> crate::NtWaitOutcome {
        // SAFETY: forwarded to the scheduler alertable wait contract.
        unsafe { crate::live::wait_event_interruptible_until_user_apc(&self.waiters,
            deadline_ns, now, apc, || self.try_wait()) }
    }
}
