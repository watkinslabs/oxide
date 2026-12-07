// Linux `thread_info::syscall_work` subset.
//
// The entry/exit decision is task-local: every uncommon-work producer stamps
// its bit as it publishes semantic state, and registry publication reconciles
// inherited state before a new task becomes visible. Tracepoint registration
// alone walks every task under tasklist ownership because it is global. The
// dispatcher reads only its current task's word.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::Task;

/// Linux `SYSCALL_WORK_SECCOMP`.
pub const SECCOMP: u32 = 1 << 0;
/// Linux `SYSCALL_WORK_SYSCALL_TRACEPOINT`.
pub const TRACEPOINT: u32 = 1 << 1;
/// Linux `SYSCALL_WORK_SYSCALL_TRACE`.
pub const PTRACE: u32 = 1 << 2;
/// Linux `SYSCALL_WORK_SYSCALL_USER_DISPATCH`.
pub const USER_DISPATCH: u32 = 1 << 5;
/// Linux `SYSCALL_WORK_SYSCALL_RSEQ_SLICE`.
pub const RSEQ_SLICE: u32 = 1 << 7;
/// Work handled before dispatching a Linux syscall.
pub const ENTER: u32 = SECCOMP | TRACEPOINT | PTRACE | USER_DISPATCH | RSEQ_SLICE;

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

/// Reconcile a task's inherited entry state before registry publication.
/// Called while REG is held, which orders tracepoints against the global walk.
/// # C: O(1)
pub(crate) fn reconcile_new_task(task: &Task) {
    let mut work = task.security.syscall_work.load(Ordering::Acquire) & !ENTER;
    if task.security.seccomp_mode.load(Ordering::Acquire) != 0 { work |= SECCOMP; }
    if TRACEPOINT_ACTIVE.load(Ordering::Acquire) { work |= TRACEPOINT; }
    if task.security.ptrace_syscall_armed.load(Ordering::Acquire) { work |= PTRACE; }
    if task.security.syscall_dispatch.armed().is_some() { work |= USER_DISPATCH; }
    if task.security.rseq_slice_granted.load(Ordering::Acquire) { work |= RSEQ_SLICE; }
    task.security.syscall_work.store(work, Ordering::Release);
}

/// Snapshot all entry work once, matching the common syscall-entry fast path.
/// # C: O(1)
#[inline(always)]
pub fn entry_work(task: Option<&Task>) -> u32 {
    task.map_or(0, |t| t.security.syscall_work.load(Ordering::Acquire) & ENTER)
}

/// Does this task owe syscall tracepoint work at this entry/exit boundary?
/// # C: O(1)
#[inline]
pub fn tracepoint_pending(task: Option<&Task>) -> bool {
    entry_work(task) & TRACEPOINT != 0
}

/// Publish whether seccomp entry work is active for this task. # C: O(1)
pub fn set_seccomp(task: &Task, active: bool) { set(task, SECCOMP, active); }

/// Publish whether syscall-user-dispatch entry work is active. # C: O(1)
pub fn set_user_dispatch(task: &Task, active: bool) { set(task, USER_DISPATCH, active); }

/// Publish whether an rseq slice grant needs revocation on entry. # C: O(1)
pub fn set_rseq_slice(task: &Task, active: bool) { set(task, RSEQ_SLICE, active); }

/// Arm or disarm the task's next ptrace syscall stop and its work bit together.
/// # C: O(1)
pub fn arm_ptrace(task: &Task, active: bool) {
    task.security.ptrace_syscall_armed.store(active, Ordering::Release);
    set(task, PTRACE, active);
}

/// Consume one ptrace syscall stop and clear its work bit. # C: O(1)
pub fn take_ptrace(task: &Task) -> bool {
    let armed = task.security.ptrace_syscall_armed.swap(false, Ordering::AcqRel);
    set(task, PTRACE, false);
    armed
}

/// Update one task's work word without disturbing future syscall-work bits.
/// # C: O(1)
pub(crate) fn set_task_tracepoint(task: &Task, active: bool) {
    set(task, TRACEPOINT, active);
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

    fn task() -> Task { Task::new(0x1948, "syscall-work", SchedClass::Normal { weight: 1024 }) }

    #[test]
    fn entry_bits_match_the_linux_work_word_layout() {
        assert_eq!(SECCOMP, 1 << 0);
        assert_eq!(TRACEPOINT, 1 << 1);
        assert_eq!(PTRACE, 1 << 2);
        assert_eq!(USER_DISPATCH, 1 << 5);
        assert_eq!(RSEQ_SLICE, 1 << 7);
        assert_eq!(ENTER, SECCOMP | TRACEPOINT | PTRACE | USER_DISPATCH | RSEQ_SLICE);
    }

    #[test]
    fn every_entry_producer_owns_exactly_its_bit() {
        let task = task();
        assert_eq!(entry_work(Some(&task)), 0);
        set_seccomp(&task, true);
        set_user_dispatch(&task, true);
        set_rseq_slice(&task, true);
        set_task_tracepoint(&task, true);
        arm_ptrace(&task, true);
        assert_eq!(entry_work(Some(&task)), ENTER);
        assert!(take_ptrace(&task));
        assert_eq!(entry_work(Some(&task)), ENTER & !PTRACE);
        assert!(!task.security.ptrace_syscall_armed.load(Ordering::Acquire));
        set_seccomp(&task, false);
        set_user_dispatch(&task, false);
        set_rseq_slice(&task, false);
        set_task_tracepoint(&task, false);
        assert_eq!(entry_work(Some(&task)), 0);
    }
}
