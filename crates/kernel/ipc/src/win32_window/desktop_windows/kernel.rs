//! The calling task, as a thread of one process's group.
use alloc::sync::{Arc, Weak};
use sched::thread_group::ThreadGroup;

/// The calling thread's id when it belongs to `group`. # C: O(1)
pub(super) fn member_tid(group: &Weak<ThreadGroup>) -> Option<u64> {
    let task = sched::live::current()?;
    Arc::downgrade(&task.thread_group).ptr_eq(group).then_some(task.tid as u64)
}
