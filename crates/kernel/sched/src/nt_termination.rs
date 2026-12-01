//! Task-owned terminal completion used by native NT process and thread waits.
//! A multi-object wait parks on its own process list, which a terminating
//! task in another process never wakes; such a wait registers that list here
//! for its duration, as a dispatcher wait block on the signaled object.

use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use alloc::{sync::Arc, vec::Vec};
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use sync::{Spinlock, TaskList as TaskListClass};

/// One-way completion published when a task enters its terminal state.
pub struct NtTermination {
    completed: AtomicBool,
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    waiters: crate::live::WaitList,
    /// Wait lists of multi-object waits naming this task, one entry per wait.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    watchers: Spinlock<Vec<Arc<crate::live::WaitList>>, TaskListClass>,
    #[cfg(test)]
    woken_lists: core::sync::atomic::AtomicUsize,
}

/// One multi-object wait's registration on a task's termination; dropping it
/// removes exactly that registration.
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub struct NtTerminationWatch {
    task: Arc<crate::Task>,
    list: Arc<crate::live::WaitList>,
}

#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
impl NtTerminationWatch {
    /// Register `list` to be woken when `task` terminates. A caller rechecks
    /// `is_complete` after registering, so a completion racing this call is
    /// observed by the predicate rather than lost. # C: O(1) amortized
    pub fn new(task: Arc<crate::Task>, list: Arc<crate::live::WaitList>) -> Self {
        task.nt_termination.watchers.lock().push(Arc::clone(&list));
        Self { task, list }
    }
}

/// Register `list` on the task a process or thread object names; other
/// object kinds signal through their own lists and answer `None`. # C: O(1)
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub fn watch_object(object: &crate::nt_object::NtObject, list: &Arc<crate::live::WaitList>) -> Option<NtTerminationWatch> {
    object.task().map(|task| NtTerminationWatch::new(task, Arc::clone(list)))
}

#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
impl Drop for NtTerminationWatch {
    fn drop(&mut self) {
        let mut watchers = self.task.nt_termination.watchers.lock();
        if let Some(index) = watchers.iter().position(|list| Arc::ptr_eq(list, &self.list)) {
            watchers.swap_remove(index);
        }
    }
}

impl NtTermination {
    /// Construct an incomplete task termination record. # C: O(1)
    pub const fn new() -> Self {
        Self {
            completed: AtomicBool::new(false),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            waiters: crate::live::WaitList::new(),
            #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
            watchers: Spinlock::new(Vec::new()),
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

    /// Wake every registered multi-object wait list outside the registry
    /// lock; answers how many were woken. # C: O(N_watchers)
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    fn wake_watchers(&self) -> usize {
        let lists: Vec<Arc<crate::live::WaitList>> = self.watchers.lock().clone();
        for list in &lists { list.wake_all(); }
        #[cfg(test)]
        self.woken_lists.fetch_add(lists.len(), Ordering::Relaxed);
        lists.len()
    }

    /// Test whether the task has reached its terminal state. # C: O(1)
    pub fn is_complete(&self) -> bool { self.completed.load(Ordering::Acquire) }

    /// Wait for task termination with native NT timeout semantics. # C: O(N_wakeups)
    /// # SAFETY: caller is process context and retains the task identity.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait(&self, deadline_ns: u64, now: impl Fn() -> u64) -> crate::WaitOutcome {
        // SAFETY: this task-owned wait list outlives the predicate wait and
        // completion has no lock that the scheduler wake path must acquire.
        unsafe { crate::live::wait_event_interruptible_until(&self.waiters, deadline_ns, now, || self.is_complete()) }
    }

    /// Alertable wait variant returning the native APC outcome. # C: O(N_wakeups)
    /// # SAFETY: caller is process context and retains the task identity.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_alertable(&self, deadline_ns: u64, now: impl Fn() -> u64,
                                 apc: impl FnMut() -> bool) -> crate::NtWaitOutcome {
        // SAFETY: forwarded to the shared alertable wait loop with a stable
        // task-owned completion predicate and no caller lock held.
        unsafe { crate::live::wait_event_interruptible_until_user_apc(
            &self.waiters, deadline_ns, now, apc, || self.is_complete()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_is_one_way_and_shared_by_all_waiters() {
        let completion = NtTermination::new();
        assert!(!completion.is_complete());
        assert!(completion.complete());
        assert!(completion.is_complete());
        assert!(!completion.complete());
        assert!(matches!(unsafe { completion.wait(0, || 0) }, crate::WaitOutcome::Ready));
    }

    #[test]
    fn watch_registers_one_wait_block_and_drop_removes_only_it() {
        let task = Arc::new(crate::Task::new(51, "nt-child", crate::SchedClass::Normal { weight: 1024 }));
        let list = Arc::new(crate::live::WaitList::new());
        let first = NtTerminationWatch::new(Arc::clone(&task), Arc::clone(&list));
        let second = NtTerminationWatch::new(Arc::clone(&task), Arc::clone(&list));
        assert_eq!(task.nt_termination.watchers.lock().len(), 2);
        drop(first);
        assert_eq!(task.nt_termination.watchers.lock().len(), 1);
        assert_eq!(task.nt_termination.wake_watchers(), 1);
        drop(second);
        assert_eq!(task.nt_termination.wake_watchers(), 0);
    }

    #[test]
    fn completion_wakes_registered_wait_lists() {
        let task = Arc::new(crate::Task::new(52, "nt-child", crate::SchedClass::Normal { weight: 1024 }));
        let list = Arc::new(crate::live::WaitList::new());
        let _watch = NtTerminationWatch::new(Arc::clone(&task), Arc::clone(&list));
        assert!(task.nt_termination.complete());
        assert!(task.nt_termination.is_complete());
        assert_eq!(task.nt_termination.woken_lists.load(Ordering::Relaxed), 1);
        assert!(!task.nt_termination.complete());
        assert_eq!(task.nt_termination.woken_lists.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn incomplete_task_wait_honors_an_expired_deadline() {
        let completion = NtTermination::new();
        assert!(matches!(unsafe { completion.wait(10, || 10) }, crate::WaitOutcome::TimedOut));
    }
}
