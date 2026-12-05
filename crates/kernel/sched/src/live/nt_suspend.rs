//! Native NT thread suspension at the scheduler-owned return checkpoint.

use alloc::sync::Arc;

use crate::{Task, TaskState, WaitState};

/// Release the final NT suspend depth through the scheduler wake owner. # C: O(N_cpus + log N)
pub fn resume_task(task: &Arc<Task>) {
    if task.nt_creation_pending.load(core::sync::atomic::Ordering::Acquire) { return; }
    if task.nt_suspend_count.load(core::sync::atomic::Ordering::Acquire) != 0 { return; }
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

/// Suspend (`true`) or resume (`false`) process `tgid` by one level: each
/// member thread's own suspension; a thread at its limit keeps its count.
/// # C: O(N_tasks)
pub fn suspend_process(tgid: u32, suspend: bool) {
    for task in process_members(tgid) {
        if suspend { let _ = task.nt_suspend(); }
        else if task.nt_resume() == 1 { resume_task(&task); }
    }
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

/// Consume a pending NT suspension only at a return-to-user safe point.
/// System work queued while suspended (`add_system_work`) runs here, then
/// the task suspends again. # C: O(schedule rounds)
/// # SAFETY: caller is the running task on its own stack, with no lock held.
pub unsafe fn suspend_current_if_requested() -> bool {
    let Some(cur) = super::current() else { return false };
    if !cur.nt_suspend_requested() { return false; }
    cur.set_sleep_state(WaitState::Uninterruptible);
    cur.nt_suspend_ack.store(true, core::sync::atomic::Ordering::Release);
    if !cur.nt_suspend_requested() {
        cur.nt_suspend_ack.store(false, core::sync::atomic::Ordering::Release);
        let _ = cur.cas_state(TaskState::Sleeping, TaskState::Runnable);
        return false;
    }
    loop {
        // SAFETY: the task published its off-rq state at this safe checkpoint.
        unsafe { super::schedule(); }
        if !cur.nt_suspend_requested() { break; }
        // Woken for system work while still suspended: run it, then suspend
        // again at this checkpoint.
        if crate::task_work::pending(cur) { crate::task_work::run(cur); }
        cur.set_sleep_state(WaitState::Uninterruptible);
        cur.nt_suspend_ack.store(true, core::sync::atomic::Ordering::Release);
        if !cur.nt_suspend_requested() { let _ = cur.cas_state(TaskState::Sleeping, TaskState::Runnable); break; }
    }
    cur.nt_suspend_ack.store(false, core::sync::atomic::Ordering::Release);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_predicate_is_false_without_a_request() {
        let task = Arc::new(Task::new(98_423, "nt-checkpoint", crate::SchedClass::Normal { weight: 1024 }));
        assert!(!task.nt_suspend_requested());
    }
}
