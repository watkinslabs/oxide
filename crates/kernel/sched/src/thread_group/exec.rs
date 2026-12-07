use alloc::sync::Arc;

#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
use crate::task::WaitOutcome;
use crate::Task;

use super::{release_reference, ExitDisposition, ThreadGroup};

impl ThreadGroup {
    /// True after every exec sibling completed switched-out retirement. # C: O(1)
    pub fn exec_siblings_gone(&self) -> bool { self.state.lock().live == 1 }

    /// One exiting member passes its exit report: whether it is the last
    /// live member to, every other having passed it already. Threads that
    /// exit together each count once under the membership lock, so exactly
    /// one of them reports the process's exit, as the reference reports it
    /// from its last running thread. # C: O(1)
    pub fn exit_report_last(&self) -> bool {
        let mut state = self.state.lock();
        state.exit_reported += 1;
        state.exit_reported >= state.live
    }

    /// Wait killably until no sibling can still execute against the outgoing mm.
    /// # SAFETY: process context on the running exec task with no scheduler lock held.
    /// # C: O(N_wakeups)
    /// # Sleeps: yes
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_exec_siblings(&self) -> WaitOutcome {
        // SAFETY: the group owns this wait list for its lifetime; the caller
        // guarantees process context and holds no lock needed by exit.
        unsafe { crate::live::wait_event_killable(&self.exec_wait, || self.exec_siblings_gone()) }
    }

    /// Retire a switched-out task exactly once and delay an early leader until
    /// the final sibling exits. # C: O(N_subscribers)
    pub fn finish_exit(&self, task: Arc<Task>) -> ExitDisposition {
        if !task.pid.claim_exit_retirement() {
            release_reference(task);
            return ExitDisposition::AlreadyRetired;
        }
        let disposition = if task.pid.is_group_leader() {
            let waitable = {
                let mut state = self.state.lock();
                state.live -= 1;
                state.exit_reported = state.exit_reported.saturating_sub(1);
                if state.live == 0 { crate::nt_exit::group_dead(self, &task); true }
                else { state.pending_leader = Some(Arc::clone(&task)); false }
            };
            if waitable {
                self.group_ended();
                ExitDisposition::WaitableLeader(task)
            } else { ExitDisposition::DeferredLeader }
        } else {
            if task.traced_by.load(core::sync::atomic::Ordering::Acquire) == 0 {
                crate::registry::mark_reaped(&task);
            }
            let pending_leader = {
                let mut state = self.state.lock();
                state.live -= 1;
                state.exit_reported = state.exit_reported.saturating_sub(1);
                if state.live == 0 { crate::nt_exit::group_dead(self, &task); state.pending_leader.take() } else { None }
            };
            release_reference(task);
            if let Some(leader) = pending_leader {
                self.group_ended();
                ExitDisposition::WaitableLeader(leader)
            } else { ExitDisposition::ReleasedThread }
        };
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        self.exec_wait.wake_all();
        disposition
    }

    /// The last thread retired, its NT code already latched (`group_dead`):
    /// drop its NT byte-range locks, cancel its pending NT I/O, leave the console, close every handle the process holds (a job whose
    /// last handle closes here no longer counts this process among those it
    /// kills), leave the job, signal the NT process object. Pidfd readiness is
    /// NOT published here: it follows the zombie's waitability in
    /// `enqueue_zombie`. Runs outside `state`; the completion takes wait-list locks.
    /// # C: O(N_waiters + N_handles)
    fn group_ended(&self) {
        self.nt_ended.store(true, core::sync::atomic::Ordering::Release);
        crate::nt_object::release_process_locks(self.leader.tid);
        self.cancel_nt_io(crate::nt_object::IoCancel::Process { pid: self.leader.tid, io_status: None });
        drop(self.detach_nt_console());
        self.nt_handles.close_all();
        crate::nt_object::release_job_process(self);
        self.nt_process_done.complete();
    }
}

#[cfg(test)]
#[path = "tests/exec.rs"]
mod tests;
