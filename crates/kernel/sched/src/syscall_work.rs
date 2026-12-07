// Linux `thread_info::syscall_work` subset.
//
// Syscall tracing is globally registered, but the entry/exit decision is
// task-local: `syscall_regfunc` stamps SYSCALL_WORK_SYSCALL_TRACEPOINT on every
// task under tasklist_lock, new tasks receive the current state at publication,
// and the dispatcher reads only its current task's word. This keeps one fast
// work test in the syscall path while tracefs owns event enablement.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::Task;

/// Linux `SYSCALL_WORK_SYSCALL_TRACEPOINT`.
pub const TRACEPOINT: u32 = 1 << 1;
/// Linux `SYSCALL_WORK_SYSCALL_USER_DISPATCH`.
pub const USER_DISPATCH: u32 = 1 << 5;

/// Global registration state used only to reconcile tasks entering REG.
/// The per-task word, not this global, is the syscall hot-path owner.
static TRACEPOINT_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Register or unregister the syscall tracepoint family.
///
/// Tracefs serializes zero/nonzero transitions under its tracepoint lock.
/// Publishing the global state before walking REG closes both races with a new
/// task: an insert before this store is caught by the walk; an insert after it
/// reconciles from the new value while holding the same task-list lock.
/// # C: O(N_tasks) on a zero/nonzero transition
pub fn set_tracepoint_active(active: bool) {
    if TRACEPOINT_ACTIVE.swap(active, Ordering::AcqRel) == active { return; }
    crate::registry::set_syscall_tracepoint_work_all(active);
}

/// Stamp a task being inserted into the live registry from the registration
/// state. Called while REG is held, which orders it against the global walk.
/// # C: O(1)
pub(crate) fn reconcile_new_task(task: &Task) {
    set_task_tracepoint(task, TRACEPOINT_ACTIVE.load(Ordering::Acquire));
}

/// Does this task owe syscall tracepoint work at this entry/exit boundary?
/// # C: O(1)
#[inline]
pub fn tracepoint_pending(task: Option<&Task>) -> bool {
    snapshot(task) & TRACEPOINT != 0
}

/// Does this task have syscall-user-dispatch entry/exit work enabled? # C: O(1)
#[inline]
pub fn user_dispatch_pending(task: Option<&Task>) -> bool {
    snapshot(task) & USER_DISPATCH != 0
}

/// Snapshot the task's syscall work once at an entry or exit boundary. # C: O(1)
#[inline(always)]
pub fn snapshot(task: Option<&Task>) -> u32 {
    task.map_or(0, |t| t.security.syscall_work.load(Ordering::Acquire))
}

/// Update one task's work word without disturbing future syscall-work bits.
/// # C: O(1)
pub(crate) fn set_task_tracepoint(task: &Task, active: bool) {
    set(task, TRACEPOINT, active);
}

/// Publish syscall-user-dispatch activation with its semantic state. # C: O(1)
pub fn set_user_dispatch(task: &Task, active: bool) {
    set(task, USER_DISPATCH, active);
}

fn set(task: &Task, bit: u32, active: bool) {
    if active {
        task.security.syscall_work.fetch_or(bit, Ordering::Release);
    } else {
        task.security.syscall_work.fetch_and(!bit, Ordering::Release);
    }
}

/// Is the syscall tracepoint family registered? Control-plane observation;
/// syscall entry must use [`tracepoint_pending`] instead. # C: O(1)
pub fn tracepoint_active() -> bool {
    TRACEPOINT_ACTIVE.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SchedClass;

    #[test]
    fn user_dispatch_and_tracepoint_own_distinct_linux_bits() {
        let task = Task::new(0x1950, "syscall-work", SchedClass::Normal { weight: 1024 });
        assert_eq!(TRACEPOINT, 1 << 1);
        assert_eq!(USER_DISPATCH, 1 << 5);
        assert_eq!(snapshot(Some(&task)), 0);
        set_user_dispatch(&task, true);
        assert_eq!(snapshot(Some(&task)), USER_DISPATCH);
        set_task_tracepoint(&task, true);
        assert_eq!(snapshot(Some(&task)), USER_DISPATCH | TRACEPOINT);
        set_user_dispatch(&task, false);
        assert_eq!(snapshot(Some(&task)), TRACEPOINT);
        set_task_tracepoint(&task, false);
        assert_eq!(snapshot(Some(&task)), 0);
    }
}
