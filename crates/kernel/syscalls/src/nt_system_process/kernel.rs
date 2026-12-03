//! Server shutdown timing (`31fl§6`): a user process's end or a new marking
//! arms the shutdown when no user process remains; the grace's end signals
//! the generation's event unless a user process is running.
use alloc::{sync::Arc, vec::Vec};
use core::time::Duration;
use sched::thread_group::ThreadGroup;
use super::SHUTDOWN_GRACE_NS;

/// The worker that runs a due shutdown.
const SHUTDOWN_CPU: usize = 0;

/// User processes running now, each thread group counted once.
/// # C: O(N_tasks * N_user_processes)
fn running_users() -> usize {
    let mut seen: Vec<Arc<ThreadGroup>> = Vec::new();
    for task in sched::registry::snapshot() {
        let group = &task.thread_group;
        if seen.iter().any(|g| Arc::ptr_eq(g, group)) { continue; }
        if sched::nt_object::is_user_process(group, task.is_nt_personality()) { seen.push(Arc::clone(group)); }
    }
    seen.len()
}

/// A user process ended or a process was newly marked system: arm the
/// shutdown when none remains. A shutdown the delayed-work table cannot hold
/// is disarmed. # C: O(running_users); # Ctx: process context, no NT lock held
pub(crate) fn user_left() {
    let Some(generation) = sched::nt_object::shutdown_after_user_left(running_users()) else { return; };
    let grace = Duration::from_nanos(SHUTDOWN_GRACE_NS);
    if !sched::live::queue_delayed_work_on(SHUTDOWN_CPU, run, generation as usize, timekeeper::monotonic_ns(), grace) {
        sched::nt_object::shutdown_disarm(generation);
    }
}

/// Canonical process final exit (`nt_window::desktop::close::process_exit`):
/// the end of an NT process never marked system is a user process leaving.
/// # C: O(running_users); # Ctx: process exit, no NT lock held
pub(crate) fn process_exit(group: &Arc<ThreadGroup>) {
    let nt = group.leader_task().is_some_and(|leader| leader.is_nt_personality());
    if nt && !sched::nt_object::is_system(group) { user_left(); }
}

/// The grace ended. # C: O(running_users); # Ctx: workqueue
fn run(arg: usize) {
    let Some(object) = sched::nt_object::shutdown_due(arg as u64, running_users()) else { return; };
    if let Some(event) = object.event() { event.set(); }
}

