//! The process-wide PEB loader lock: a recursive mutant object a thread of
//! the process acquires through the one select owner.

use super::ThreadGroup;

impl ThreadGroup {
    /// Acquire the PEB lock for thread `tid`, recursively; false when a
    /// Linux signal ended the wait. # Sleeps: yes
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn acquire_peb_lock(&self, tid: u64) -> bool {
        // SAFETY: called from process context by a thread of this group; the
        // lock object and the group's wait list outlive the wait.
        unsafe { crate::nt_object::acquire_mutant(&self.nt_peb_lock, tid, &self.nt_handles().waiter_list()) }
    }

    /// Release one level of `tid`'s PEB lock; false when `tid` does not own it. # C: O(1)
    pub fn release_peb_lock(&self, tid: u64) -> bool {
        self.nt_peb_lock.mutant().is_some_and(|mutant| mutant.release(tid).is_ok())
    }
}
