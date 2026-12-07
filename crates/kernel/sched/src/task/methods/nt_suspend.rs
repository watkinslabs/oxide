use core::sync::atomic::Ordering;

use crate::Task;

/// Windows/Wine's maximum per-thread suspend depth.
pub const NT_MAX_SUSPEND_COUNT: u32 = 127;

impl Task {
    /// Increase the thread's own NT suspend depth, returning its prior own
    /// depth or overflow. # C: O(1)
    pub fn nt_suspend(&self) -> Result<u32, ()> {
        let result = self.nt_suspend_count.fetch_update(Ordering::AcqRel, Ordering::Acquire,
            |count| (count < NT_MAX_SUSPEND_COUNT).then_some(count + 1));
        match result {
            Ok(previous) => { if previous == 0 { self.nt_request_stop(); } Ok(previous) }
            Err(_) => Err(()),
        }
    }

    /// Send a running thread to its suspend checkpoint. # C: O(1)
    pub(crate) fn nt_request_stop(&self) {
        crate::preempt::resched::set_tsk_need_resched(self);
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        if self.on_cpu.load(Ordering::Acquire) {
            crate::live::ttwu::resched_curr(self.cpu.load(Ordering::Acquire) as u32);
        }
    }

    /// The thread's own suspend depth, apart from its process's. # C: O(1)
    pub fn nt_own_suspend_count(&self) -> u32 { self.nt_suspend_count.load(Ordering::Acquire) }

    /// Decrease the NT suspend depth without allowing an underflow. Returns
    /// the depth observed before the resume request. # C: O(1)
    pub fn nt_resume(&self) -> u32 {
        self.nt_suspend_count.fetch_update(Ordering::AcqRel, Ordering::Acquire,
            |count| Some(count.saturating_sub(1))).unwrap_or(0)
    }

    /// Whether this task owes an NT suspension checkpoint: its own depth,
    /// or its process's for any thread but a system thread or one created
    /// to bypass process freezes. # C: O(1)
    /// A dying thread owes none: once its process is exiting (the group-exit
    /// latch a fatal signal or a process termination sets) or the thread has
    /// entered its exit path, a suspension no longer holds it, as Linux never
    /// stops or freezes a dying task. Its exit path may sleep, and the
    /// fatal signal that woke it from the checkpoint is already consumed.
    pub fn nt_suspend_requested(&self) -> bool {
        let requested = self.nt_suspend_count.load(Ordering::Acquire) != 0
            || self.thread_group.nt_process_suspend.load(Ordering::Acquire) != 0 && self.nt_process_suspendable();
        requested && !self.exiting.load(Ordering::Acquire) && self.thread_group.group_exit_status().is_none()
            && !self.nt_suspend_deferred()
    }

    /// Native work an NT suspension waits out, on the thread's way to a
    /// PE-visible state: its native start before it enters PE (the work an
    /// NT kernel does before a thread's first instruction), or system work
    /// with the native callbacks it makes. Neither parks at the checkpoint
    /// nor has its wakes held; the suspension holds the thread at its next
    /// return to user mode after. # C: O(1)
    pub fn nt_suspend_deferred(&self) -> bool {
        self.nt_native_thread.starting() || self.nt_system_work.load(Ordering::Acquire) != 0
    }

    /// Whether process-wide suspension reaches this thread: neither a
    /// system thread (`31n§2`) nor one created to bypass process freezes.
    /// # C: O(1)
    pub fn nt_process_suspendable(&self) -> bool {
        !self.nt_thread_info.bypasses_process_suspend() && !self.nt_native_thread.lock().system_thread()
    }

    /// Claim the single activation of an off-runqueue NT child. # C: O(1)
    pub fn claim_nt_initial_wake(&self) -> bool {
        if self.nt_creation_pending.load(Ordering::Acquire) || self.nt_suspend_requested()
            || self.on_rq.load(Ordering::Acquire) || self.on_cpu.load(Ordering::Acquire) { return false; }
        self.cas_state(crate::TaskState::Runnable, crate::TaskState::Waking).is_ok()
    }

    /// Claim an NT-suspended task for system work (the object server runs
    /// a system APC in a suspended thread): one asleep at its suspend
    /// checkpoint, or in an interruptible wait, goes Sleeping→Waking while
    /// its suspension stays requested; it runs the work and suspends again.
    /// # C: O(1)
    pub fn claim_nt_system_wake(&self) -> bool {
        if !self.nt_suspend_requested() { return false; }
        let mut seen = self.state.load(Ordering::Acquire);
        loop {
            if crate::TaskState::from_u8(seen) != Some(crate::TaskState::Sleeping) { return false; }
            let at_checkpoint = self.nt_suspend_ack.load(Ordering::Acquire);
            if !at_checkpoint && crate::WaitState::from_state_bits(seen) != crate::WaitState::Interruptible { return false; }
            let next = (seen & !crate::TaskState::LIFECYCLE_MASK) | crate::TaskState::Waking as u8;
            match self.state.compare_exchange_weak(seen, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    self.nt_suspend_ack.store(false, Ordering::Release);
                    self.wake_seq.fetch_add(1, Ordering::AcqRel);
                    return true;
                }
                Err(now) => seen = now,
            }
        }
    }

    /// Claim the first activation of a suspended NT child that never ran,
    /// for system work: it starts, runs the work on its way to user mode and
    /// stops at the suspend checkpoint before its first user instruction.
    /// # C: O(1)
    pub fn claim_nt_system_start(&self) -> bool {
        if self.nt_creation_pending.load(Ordering::Acquire) || !self.nt_suspend_requested()
            || self.on_rq.load(Ordering::Acquire) || self.on_cpu.load(Ordering::Acquire) { return false; }
        self.cas_state(crate::TaskState::Runnable, crate::TaskState::Waking).is_ok()
    }

    /// Claim the first activation of an NT child that never ran, for a
    /// fatal signal: a suspended child is off every runqueue, and only
    /// running lets it take the signal and exit, as a termination ends a
    /// suspension. # C: O(1)
    pub fn claim_nt_fatal_start(&self) -> bool {
        if self.nt_creation_pending.load(Ordering::Acquire) || !self.nt_fatal_signal_pending()
            || self.on_rq.load(Ordering::Acquire) || self.on_cpu.load(Ordering::Acquire) { return false; }
        self.cas_state(crate::TaskState::Runnable, crate::TaskState::Waking).is_ok()
    }

    /// Claim a sleeping task for the final NT resume. # C: O(1)
    /// A fatal signal is pending: SIGKILL, which a fatal default action
    /// becomes. It ends an NT suspension as it ends a stopped task. # C: O(N_sig)
    pub fn nt_fatal_signal_pending(&self) -> bool {
        crate::task::signal_pending_state(self, crate::WaitState::Killable)
    }

    pub(crate) fn claim_nt_wake(&self) -> bool {
        if self.nt_suspend_requested() { return false; }
        let mut seen = self.state.load(Ordering::Acquire);
        loop {
            if crate::TaskState::from_u8(seen) != Some(crate::TaskState::Sleeping) { return false; }
            if !self.nt_suspend_ack.load(Ordering::Acquire)
                && !self.nt_wake_pending.load(Ordering::Acquire) { return false; }
            let next = (seen & !crate::TaskState::LIFECYCLE_MASK) | crate::TaskState::Waking as u8;
            match self.state.compare_exchange_weak(seen, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    self.nt_suspend_ack.store(false, Ordering::Release);
                    self.nt_wake_pending.store(false, Ordering::Release);
                    return true;
                }
                Err(now) => seen = now,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SchedClass, TaskState, WaitState};

    #[test]
    fn suspend_depth_matches_native_bound_and_reports_prior_value() {
        let task = alloc::sync::Arc::new(Task::new(98_421, "nt-suspend", SchedClass::Normal { weight: 1024 }));
        for expected in 0..NT_MAX_SUSPEND_COUNT { assert_eq!(task.nt_suspend(), Ok(expected)); }
        assert_eq!(task.nt_suspend(), Err(()));
        assert_eq!(task.nt_suspend_count.load(Ordering::Acquire), NT_MAX_SUSPEND_COUNT);
    }

    /// System work reaches a suspended thread at its checkpoint or in an
    /// interruptible wait, never one in an uninterruptible wait, and starts
    /// one that never ran; its suspension stays requested throughout.
    #[test]
    fn system_work_wakes_a_suspended_thread_and_starts_one_that_never_ran() {
        let new = |tid| alloc::sync::Arc::new(Task::new(tid, "nt-system-work", SchedClass::Normal { weight: 1024 }));
        let at_checkpoint = new(98_430);
        at_checkpoint.set_sleep_state(WaitState::Uninterruptible);
        assert!(!at_checkpoint.claim_nt_system_wake(), "nothing to deliver past while not suspended");
        assert_eq!(at_checkpoint.nt_suspend(), Ok(0));
        assert!(!at_checkpoint.claim_nt_system_wake(), "an uninterruptible wait is not interrupted");
        at_checkpoint.nt_suspend_ack.store(true, Ordering::Release);
        assert!(at_checkpoint.claim_nt_system_wake());
        assert_eq!(at_checkpoint.state(), TaskState::Waking);
        assert!(at_checkpoint.nt_suspend_requested() && !at_checkpoint.nt_suspend_ack.load(Ordering::Acquire));
        let waiting = new(98_431);
        waiting.set_sleep_state(WaitState::Interruptible);
        assert_eq!(waiting.nt_suspend(), Ok(0));
        assert!(waiting.claim_nt_system_wake(), "an interruptible wait ends for system work");
        let unstarted = new(98_432);
        assert!(!unstarted.claim_nt_system_start(), "an unsuspended child is the final resume's to place");
        assert_eq!(unstarted.nt_suspend(), Ok(0));
        assert!(!unstarted.claim_nt_initial_wake());
        assert!(unstarted.claim_nt_system_start());
        assert_eq!(unstarted.state(), TaskState::Waking);
        assert!(!unstarted.claim_nt_system_start(), "one activation");
    }

    /// A suspended child that never ran starts for a fatal signal, once;
    /// without one it stays where its creator left it.
    #[test]
    fn a_fatal_signal_starts_a_suspended_child_that_never_ran() {
        let task = alloc::sync::Arc::new(Task::new(98_435, "nt-fatal-start", SchedClass::Normal { weight: 1024 }));
        assert_eq!(task.nt_suspend(), Ok(0));
        assert!(!task.claim_nt_fatal_start(), "no fatal signal pending");
        task.nt_creation_pending.store(true, Ordering::Release);
        task.sigpending.fetch_or(crate::signum::Signum::Sigkill.bit(), Ordering::Release);
        assert!(!task.claim_nt_fatal_start(), "the creator has not published it");
        task.nt_creation_pending.store(false, Ordering::Release);
        assert!(task.claim_nt_fatal_start());
        assert_eq!(task.state(), TaskState::Waking);
        assert!(!task.claim_nt_fatal_start(), "one activation");
    }

    /// A suspended thread killed out of its checkpoint sleeps again on its
    /// way out (an exit-path wait), with the SIGKILL already consumed: the
    /// group exit, or its own exit, ends the suspension so that wait's
    /// ordinary wake reaches it. A thread of a live process stays suspended.
    #[test]
    fn a_dying_thread_is_no_longer_suspended() {
        let new = |tid| alloc::sync::Arc::new(Task::new(tid, "nt-dying", SchedClass::Normal { weight: 1024 }));
        let group_exit = new(98_433);
        assert_eq!(group_exit.nt_suspend(), Ok(0));
        group_exit.set_sleep_state(WaitState::Uninterruptible);
        assert!(!group_exit.claim_wake(), "a live suspended thread is not woken");
        let _ = group_exit.thread_group.group_exit(0);
        assert!(!group_exit.nt_suspend_requested());
        assert!(group_exit.claim_wake(), "the exit-path wait of a dying process is woken");
        let exiting = new(98_434);
        assert_eq!(exiting.nt_suspend(), Ok(0));
        exiting.set_sleep_state(WaitState::Uninterruptible);
        exiting.exiting.store(true, Ordering::Release);
        assert!(!exiting.nt_suspend_requested());
        assert!(exiting.claim_wake(), "a thread in its exit path is woken");
    }

    #[test]
    fn ordinary_wake_is_deferred_while_native_suspend_is_active() {
        let task = alloc::sync::Arc::new(Task::new(98_422, "nt-wake", SchedClass::Normal { weight: 1024 }));
        task.set_sleep_state(WaitState::Uninterruptible);
        assert_eq!(task.nt_suspend(), Ok(0));
        assert!(!task.claim_wake());
        assert!(task.nt_wake_pending.load(Ordering::Acquire));
        assert!(!task.claim_nt_wake(), "resume wake requires the final depth release");
        assert_eq!(task.nt_resume(), 1);
        assert!(task.claim_nt_wake());
        assert_eq!(task.state(), TaskState::Waking);
    }
}
