//! Native NT thread suspension at the scheduler-owned return checkpoint.

use alloc::sync::Arc;

use crate::{Task, TaskState, WaitState};

/// Wake a thread neither its own nor its process's depth still suspends,
/// through the scheduler wake owner. # C: O(N_cpus + log N)
pub fn resume_task(task: &Arc<Task>) {
    if task.nt_creation_pending.load(core::sync::atomic::Ordering::Acquire) { return; }
    if task.nt_suspend_requested() { return; }
    if task.nt_suspend_ack.load(core::sync::atomic::Ordering::Acquire)
        || task.nt_wake_pending.load(core::sync::atomic::Ordering::Acquire) {
        // SAFETY: the task Arc pins the target; this owns the state-to-rq transition.
        unsafe { super::ttwu::wake_nt_suspended(Arc::clone(task)); }
    } else if task.claim_nt_initial_wake() {
        // CREATE_SUSPENDED tasks are published Runnable but intentionally stay
        // off-rq until their first final resume.
        // SAFETY: the Runnable-to-Waking claim excludes concurrent birth/resume
        // placement; this Arc pins the task through the scheduler activation.
        unsafe { super::ttwu::place_runnable(Arc::clone(task), false); }
    }
}

/// The threads of process `tgid` a process suspension reaches: every live
/// thread except the system threads (`31n§2`). # C: O(N_tasks)
pub fn process_members(tgid: u32) -> alloc::vec::Vec<Arc<Task>> {
    crate::registry::thread_group_members(tgid).into_iter()
        .filter(|task| !task.nt_termination.is_complete() && !task.nt_native_thread.lock().system_thread())
        .collect()
}

/// Suspend (`true`) or resume (`false`) process `tgid` by one level of its
/// process-wide depth, apart from each thread's own: the first level stops
/// every member it reaches, the last wakes each one no longer suspended. A
/// resume of a process not suspended is nothing. The debug-event freeze's
/// depth; `NtSuspendProcess` is `suspend_process_threads`. # C: O(N_tasks)
pub fn suspend_process(tgid: u32, suspend: bool) {
    let members: alloc::vec::Vec<Arc<Task>> = process_members(tgid).into_iter().filter(|task| task.nt_process_suspendable()).collect();
    let Some(group) = members.first().map(|task| Arc::clone(&task.thread_group)) else { return };
    let depth = &group.nt_process_suspend;
    if suspend {
        if depth.fetch_add(1, core::sync::atomic::Ordering::AcqRel) == 0 { for task in &members { task.nt_request_stop(); } }
    } else if depth.fetch_update(core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Acquire, |depth| depth.checked_sub(1)) == Ok(1) {
        for task in &members { resume_task(task); }
    }
}

/// `NtSuspendProcess` (`true`) / `NtResumeProcess` (`false`): one level of
/// each member's own depth, as a thread suspend or resume of each, passing
/// by the threads process suspension does not reach. A thread at its limit
/// keeps its count and the call reports the overflow (`Err`) once every
/// other member is suspended. # C: O(N_tasks + N_cpus)
pub fn suspend_process_threads(tgid: u32, suspend: bool) -> Result<(), ()> {
    let mut result = Ok(());
    for task in process_members(tgid).iter().filter(|task| task.nt_process_suspendable()) {
        if !suspend { resume_thread(task); } else if task.nt_suspend().is_err() { result = Err(()); }
    }
    result
}

/// `NtResumeThread`: one level of the thread's own depth, returning the own
/// depth before it. Its last own level replays the debug events held for
/// its resume (`DBG_REPLY_LATER`), then wakes it unless its process is
/// still suspended. # C: O(queue + N_cpus)
pub fn resume_thread(task: &Arc<Task>) -> u32 {
    let previous = task.nt_resume();
    if previous == 1 { crate::nt_object::resume_delayed_debug_events(task); }
    resume_task(task);
    previous
}

/// Queue task work `payload` on `task` as system work: delivered even while
/// the task is NT-suspended, as the object server runs a system APC in a
/// suspended thread. A suspended task asleep at its checkpoint or in an
/// interruptible wait wakes to run it; one that never ran starts, runs it
/// and stops at the checkpoint; any other runs it at its next return.
/// # C: O(1) + one wake
pub fn add_system_work<T: crate::task_work::Callback + 'static>(task: &Arc<Task>, token: crate::task_work::TaskWork, payload: Arc<T>)
    -> Result<(), (crate::task_work::TaskWork, Arc<T>)> {
    crate::task_work::add(task, token, payload)?;
    if task.claim_nt_system_wake() {
        // SAFETY: Sleeping→Waking is exclusively claimed; placement owns the Arc.
        unsafe { super::ttwu::place_runnable(Arc::clone(task), crate::preempt::hardirq_count() != 0); }
    } else if task.claim_nt_system_start() {
        // SAFETY: the Runnable-to-Waking claim excludes the final resume's
        // initial placement; this Arc pins the task through activation.
        unsafe { super::ttwu::place_runnable(Arc::clone(task), false); }
    }
    Ok(())
}

/// What the checkpoint does once its sleep is published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointStep {
    /// The suspension ended, or a fatal signal is pending: return to user.
    Leave,
    /// System work is queued (`add_system_work`): run it, then suspend again.
    RunWork,
    /// Sleep until a resume, a fatal signal or system work wakes it.
    Park,
}

/// The checkpoint's decision, taken after it publishes its sleep: a resume,
/// a kill or system work that raced the publication found no sleeper to
/// wake and is seen here instead of being lost. # C: O(1)
pub const fn checkpoint_step(requested: bool, fatal: bool, work_pending: bool) -> CheckpointStep {
    if !requested || fatal { CheckpointStep::Leave } else if work_pending { CheckpointStep::RunWork } else { CheckpointStep::Park }
}

/// Whether a return to user mode stops at the NT suspend checkpoint: a
/// suspension is requested and the thread is not running system work there
/// (whose user-mode callbacks return to user mode while it stays
/// suspended). # C: O(1)
pub const fn checkpoint_applies(requested: bool, system_work_depth: u32) -> bool { requested && system_work_depth == 0 }

/// Consume a pending NT suspension only at a return-to-user safe point.
/// System work queued while suspended (`add_system_work`) runs here, then
/// the task suspends again. Answers whether the thread slept here.
/// # C: O(schedule rounds)
/// # SAFETY: caller is the running task on its own stack, with no lock held.
pub unsafe fn suspend_current_if_requested() -> bool {
    let Some(cur) = super::current() else { return false };
    if !checkpoint_applies(cur.nt_suspend_requested(), cur.nt_system_work.load(core::sync::atomic::Ordering::Acquire)) { return false; }
    // A fatal signal ends the thread instead: the return path delivers it.
    if cur.nt_fatal_signal_pending() { return false; }
    // `/proc/<pid>/wchan` names this checkpoint, not the last wait the
    // thread left before it suspended (the stop path records itself alike).
    cur.park_site.set(core::panic::Location::caller());
    let mut slept = false;
    loop {
        // Killable, as Linux parks a stopped task: only a fatal signal, the
        // final resume or system work wakes it.
        cur.set_sleep_state(WaitState::Killable);
        cur.nt_suspend_ack.store(true, core::sync::atomic::Ordering::Release);
        match checkpoint_step(cur.nt_suspend_requested(), cur.nt_fatal_signal_pending(), crate::task_work::pending(cur)) {
            CheckpointStep::Leave => {
                cur.nt_suspend_ack.store(false, core::sync::atomic::Ordering::Release);
                let _ = cur.cas_state(TaskState::Sleeping, TaskState::Runnable);
                return slept;
            }
            CheckpointStep::RunWork => {
                cur.nt_suspend_ack.store(false, core::sync::atomic::Ordering::Release);
                let _ = cur.cas_state(TaskState::Sleeping, TaskState::Runnable);
                cur.nt_system_work.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
                crate::task_work::run(cur);
                cur.nt_system_work.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
            }
            CheckpointStep::Park => {
                // SAFETY: the task published its off-rq state at this safe checkpoint.
                unsafe { super::schedule(); }
                slept = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// System work queued while the thread was on its way to the checkpoint
    /// runs before it sleeps; an ended suspension or a kill leaves first.
    #[test]
    fn checkpoint_runs_work_queued_before_it_slept() {
        assert_eq!(checkpoint_step(true, false, true), CheckpointStep::RunWork);
        assert_eq!(checkpoint_step(true, false, false), CheckpointStep::Park);
        assert_eq!(checkpoint_step(false, false, true), CheckpointStep::Leave);
        assert_eq!(checkpoint_step(true, true, true), CheckpointStep::Leave);
    }

    /// System work at the checkpoint (a remote thread creation through the
    /// native factory's user-mode callback) returns to user mode while the
    /// thread stays suspended; only outside it does the checkpoint stop.
    #[test]
    fn system_work_returns_to_user_without_the_checkpoint() {
        assert!(checkpoint_applies(true, 0));
        assert!(!checkpoint_applies(true, 1));
        assert!(!checkpoint_applies(false, 0));
    }

    /// A thread created to bypass process freezes owes no checkpoint to its
    /// process's depth, only to its own.
    #[test]
    fn process_depth_passes_by_a_bypassing_thread() {
        let task = Arc::new(Task::new(98_424, "nt-bypass", crate::SchedClass::Normal { weight: 1024 }));
        task.thread_group.nt_process_suspend.store(1, core::sync::atomic::Ordering::Release);
        assert!(task.nt_suspend_requested());
        task.nt_thread_info.bypass_process_suspend();
        assert!(!task.nt_suspend_requested(), "process suspension does not reach a bypassing thread");
        assert_eq!(task.nt_suspend(), Ok(0));
        assert!(task.nt_suspend_requested(), "its own depth still suspends it");
    }

    /// `NtSuspendProcess` raises each reached member's own depth and
    /// `NtResumeProcess` lowers it; the bypassing thread keeps none, so the
    /// thread that froze its own process can resume it.
    #[test]
    fn process_suspend_is_one_level_of_each_members_own_depth() {
        let leader = Arc::new(Task::new(98_425, "nt-proc-leader", crate::SchedClass::Normal { weight: 1024 }));
        let bypass = Arc::new(Task::new(98_426, "nt-proc-bypass", crate::SchedClass::Normal { weight: 1024 }));
        bypass.tgid.store(leader.tid, core::sync::atomic::Ordering::Release);
        bypass.nt_thread_info.bypass_process_suspend();
        // Asleep in an ordinary wait: a resume has no placement to make.
        leader.set_sleep_state(crate::WaitState::Interruptible);
        bypass.set_sleep_state(crate::WaitState::Interruptible);
        crate::registry::insert(&leader);
        crate::registry::insert(&bypass);
        assert_eq!(suspend_process_threads(leader.tid, true), Ok(()));
        assert_eq!(leader.nt_own_suspend_count(), 1, "a process suspend is a thread suspend of the member");
        assert_eq!(bypass.nt_own_suspend_count(), 0);
        assert!(!bypass.nt_suspend_requested());
        assert_eq!(suspend_process_threads(leader.tid, false), Ok(()));
        assert_eq!(leader.nt_own_suspend_count(), 0);
        while leader.nt_suspend().is_ok() {}
        assert_eq!(suspend_process_threads(leader.tid, true), Err(()), "a member at its limit reports the overflow");
    }

    #[test]
    fn checkpoint_predicate_is_false_without_a_request() {
        let task = Arc::new(Task::new(98_423, "nt-checkpoint", crate::SchedClass::Normal { weight: 1024 }));
        assert!(!task.nt_suspend_requested());
    }
}
