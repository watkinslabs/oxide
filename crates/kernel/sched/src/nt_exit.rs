//! NT exit codes. A thread's code is a full 32-bit value kept on its thread
//! object (`NtTermination`), independent of the Linux exit byte; a process's
//! code is latched on its thread group. Writers: thread termination stores the
//! thread's code; process termination stores a nonzero code on every running
//! thread and on the process; the final thread's own code becomes the process
//! code when no termination named one first.

use core::sync::atomic::{AtomicU64, Ordering};
use crate::{Task, thread_group::ThreadGroup};

// Every 32-bit code is valid, so "no code yet" lives above that range.
const UNSET: u64 = 1 << 32;

/// A thread's NT exit code. # Lk: lock-free
pub struct ThreadExitCode(AtomicU64);

impl ThreadExitCode {
    /// No code recorded. # C: O(1)
    pub const fn new() -> Self { Self(AtomicU64::new(UNSET)) }
    /// Thread termination names the code; a later one replaces it. # C: O(1)
    pub fn set(&self, code: u32) { self.0.store(u64::from(code), Ordering::Release); }
    /// Record `code` only when no termination named one. # C: O(1)
    pub fn settle(&self, code: u32) {
        let _ = self.0.compare_exchange(UNSET, u64::from(code), Ordering::AcqRel, Ordering::Acquire);
    }
    /// Recorded code, if any. # C: O(1)
    pub fn get(&self) -> Option<u32> { self.0.load(Ordering::Acquire).try_into().ok() }
}

/// A process's NT exit code. # Lk: lock-free
pub struct ProcessExitCode(AtomicU64);

impl ProcessExitCode {
    /// Process still active. # C: O(1)
    pub const fn new() -> Self { Self(AtomicU64::new(UNSET)) }
    /// Process termination: a nonzero code replaces any earlier one; zero
    /// names the code only when none is recorded. # C: O(1)
    pub fn terminate(&self, code: u32) {
        if code != 0 { self.0.store(u64::from(code), Ordering::Release); } else { self.latch_final(0); }
    }
    /// The final thread's code, unless a termination recorded one. # C: O(1)
    pub fn latch_final(&self, code: u32) {
        let _ = self.0.compare_exchange(UNSET, u64::from(code), Ordering::AcqRel, Ordering::Acquire);
    }
    /// Recorded code; `None` while the process is active. # C: O(1)
    pub fn get(&self) -> Option<u32> { self.0.load(Ordering::Acquire).try_into().ok() }
}

/// Terminate thread `task` with `code`, before its exit is carried out. # C: O(1)
pub fn terminate_thread(task: &Task, code: u32) { task.nt_termination.exit_code.set(code); }

/// Terminate the process of `member` with `code`, before its threads are
/// killed: every running thread and the process record a nonzero code.
/// # C: O(N_threads)
pub fn terminate_process(member: &Task, code: u32) {
    member.thread_group.nt_exit_code.terminate(code);
    if code == 0 { return; }
    for task in crate::registry::thread_group_members(member.tgid.load(Ordering::Acquire)) {
        if !task.nt_termination.is_complete() { task.nt_termination.exit_code.set(code); }
    }
    if !member.nt_termination.is_complete() { member.nt_termination.exit_code.set(code); }
}

/// Terminate another process: record `code`, latch its Linux exit byte for
/// the group, then kill every thread. The latch winner kills them all at
/// once; a group whose exit an earlier latch already started is being killed
/// by that latch's winner. A group with no leader task has nothing to kill.
/// # C: O(N_threads)
pub fn kill_process(group: &ThreadGroup, code: u32) {
    let Some(leader) = group.leader_task() else { return; };
    terminate_process(&leader, code);
    let decision = group.group_exit(crate::exit::status::from_exit_code(u64::from(code)));
    #[cfg(any(target_os = "oxide-kernel", feature = "hosted"))]
    if decision.zap { crate::live::zap_thread_group(leader.tgid.load(Ordering::Acquire)); }
    #[cfg(not(any(target_os = "oxide-kernel", feature = "hosted")))]
    let _ = decision;
}

/// Exit of `task` with Linux exit byte `linux_code`, before its thread object
/// completes. A thread no termination named keeps its Linux exit code; the
/// final thread publishes the process code before any process wait wakes.
/// # C: O(1)
pub fn thread_exiting(task: &Task, linux_code: u32) {
    task.nt_termination.exit_code.settle(linux_code);
    if task.thread_group.is_single_member() { group_dead(&task.thread_group, task); }
}

/// The group's final thread `last` has exited. # C: O(1)
pub fn group_dead(group: &ThreadGroup, last: &Task) {
    group.nt_exit_code.latch_final(last.nt_termination.exit_code.get().unwrap_or(0));
}

#[cfg(test)]
#[path = "tests/nt_exit.rs"]
mod tests;
