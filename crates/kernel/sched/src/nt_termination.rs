//! NT terminal completions. `NtCompletion` is the one-way signal a native
//! process or thread object takes: the thread's on its task
//! (`NtTermination`, completed at `mark_done`), the process's on its thread
//! group (completed by `ThreadGroup::finish_exit` when the last thread
//! retires, so an early leader exit leaves the process active). Multi-object
//! waits register on it through `nt_object::watch_object`.

use core::sync::atomic::{AtomicBool, Ordering};

/// One-way completion waking every NT waiter and registered wait block.
pub struct NtCompletion {
    completed: AtomicBool,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    waiters: crate::live::WaitList,
    /// Wait blocks of multi-object waits naming this completion's object.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    blocks: crate::nt_object::WaitBlocks,
    #[cfg(test)]
    woken_lists: core::sync::atomic::AtomicUsize,
}

impl NtCompletion {
    /// Construct an incomplete completion. # C: O(1)
    pub const fn new() -> Self {
        Self {
            completed: AtomicBool::new(false),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            waiters: crate::live::WaitList::new(),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            blocks: crate::nt_object::WaitBlocks::new(),
            #[cfg(test)]
            woken_lists: core::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Publish terminal state once and wake every NT waiter. # C: O(N_waiters)
    pub fn complete(&self) -> bool {
        if self.completed.swap(true, Ordering::AcqRel) { return false; }
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.waiters.wake_all();
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.wake_watchers();
        true
    }

    /// Wake every registered multi-object wait list; answers how many. # C: O(N_blocks)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    fn wake_watchers(&self) -> usize {
        let woken = self.blocks.wake();
        #[cfg(test)]
        self.woken_lists.fetch_add(woken, Ordering::Relaxed);
        woken
    }

    /// Wait blocks of the multi-object waits naming this completion. # C: O(1)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub fn blocks(&self) -> &crate::nt_object::WaitBlocks { &self.blocks }

    /// Test whether terminal state was published. # C: O(1)
    pub fn is_complete(&self) -> bool { self.completed.load(Ordering::Acquire) }

    /// Wait for completion with native NT timeout semantics. # C: O(N_wakeups)
    /// # SAFETY: caller is process context and retains the completion's owner.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait(&self, deadline_ns: u64, now: impl Fn() -> u64) -> crate::WaitOutcome {
        // SAFETY: this owner-held wait list outlives the predicate wait and
        // completion has no lock that the scheduler wake path must acquire.
        unsafe { crate::live::wait_event_interruptible_until(&self.waiters, deadline_ns, now, || self.is_complete()) }
    }

    /// Alertable wait variant returning the native APC outcome. # C: O(N_wakeups)
    /// # SAFETY: caller is process context and retains the completion's owner.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_alertable(&self, deadline_ns: u64, now: impl Fn() -> u64,
                                 apc: impl FnMut() -> bool) -> crate::NtWaitOutcome {
        // SAFETY: forwarded to the shared alertable wait loop with a stable
        // owner-held completion predicate and no caller lock held.
        unsafe { crate::live::wait_event_interruptible_until_user_apc(
            &self.waiters, deadline_ns, now, apc, || self.is_complete()) }
    }
}

impl Default for NtCompletion { fn default() -> Self { Self::new() } }

/// A thread's terminal completion and NT exit code.
pub struct NtTermination {
    done: NtCompletion,
    /// The thread's NT exit code (`nt_exit`).
    pub exit_code: crate::nt_exit::ThreadExitCode,
}

impl NtTermination {
    /// Construct an incomplete task termination record. # C: O(1)
    pub const fn new() -> Self {
        Self { done: NtCompletion::new(), exit_code: crate::nt_exit::ThreadExitCode::new() }
    }

    /// Exit code a thread query reports; `None` while the thread runs. # C: O(1)
    pub fn reported_exit_code(&self) -> Option<u32> {
        self.is_complete().then(|| self.exit_code.get().unwrap_or(0))
    }
}

impl core::ops::Deref for NtTermination {
    type Target = NtCompletion;
    fn deref(&self) -> &NtCompletion { &self.done }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_is_one_way_and_shared_by_all_waiters() {
        let completion = NtCompletion::new();
        assert!(!completion.is_complete());
        assert!(completion.complete());
        assert!(completion.is_complete());
        assert!(!completion.complete());
        assert!(matches!(unsafe { completion.wait(0, || 0) }, crate::WaitOutcome::Ready));
    }

    use alloc::sync::Arc;

    fn thread(tid: u32) -> (Arc<crate::Task>, Arc<crate::nt_object::NtObject>) {
        let task = Arc::new(crate::Task::new(tid, "nt-child", crate::SchedClass::Normal { weight: 1024 }));
        let object = crate::nt_object::NtObject::new_thread(1, Arc::clone(&task));
        (task, object)
    }

    #[test]
    fn watch_registers_one_wait_block_and_drop_removes_only_it() {
        let (task, object) = thread(51);
        let list = Arc::new(crate::live::WaitList::new());
        let first = crate::nt_object::watch_object(&object, &list).unwrap();
        let second = crate::nt_object::watch_object(&object, &list).unwrap();
        assert_eq!(task.nt_termination.blocks().len(), 2);
        drop(first);
        assert_eq!(task.nt_termination.blocks().len(), 1);
        assert_eq!(task.nt_termination.wake_watchers(), 1);
        drop(second);
        assert_eq!(task.nt_termination.wake_watchers(), 0);
    }

    #[test]
    fn completion_wakes_registered_wait_lists() {
        let (task, object) = thread(52);
        let list = Arc::new(crate::live::WaitList::new());
        let _watch = crate::nt_object::watch_object(&object, &list).unwrap();
        assert!(task.nt_termination.complete());
        assert!(task.nt_termination.is_complete());
        assert_eq!(task.nt_termination.done.woken_lists.load(Ordering::Relaxed), 1);
        assert!(!task.nt_termination.complete());
        assert_eq!(task.nt_termination.done.woken_lists.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn incomplete_task_wait_honors_an_expired_deadline() {
        let completion = NtCompletion::new();
        assert!(matches!(unsafe { completion.wait(10, || 10) }, crate::WaitOutcome::TimedOut));
    }
}
