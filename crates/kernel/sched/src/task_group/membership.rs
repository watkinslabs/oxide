//! A scheduler assignment owns its registered fair group. The ID itself is the
//! reference carried in a task slot. Readers on rq hot paths need one load.

use core::sync::atomic::{AtomicU64, Ordering};
use super::{Entry, GROUPS, ROOT_GROUP_ID};

pub(crate) struct GroupHold(u64);

impl GroupHold {
    pub(crate) fn acquire(id: u64) -> Self {
        if id != ROOT_GROUP_ID {
            let mut groups = GROUPS.lock();
            let entry = groups.get_mut(&id).expect("missing scheduler group on attach");
            assert!(entry.linked, "task attached to unlinked scheduler group");
            entry.uses += 1;
        }
        Self(id)
    }

}

fn put(id: u64) -> Option<Entry> {
    if id == ROOT_GROUP_ID { return None; }
    let mut groups = GROUPS.lock();
    let entry = groups.get_mut(&id).expect("scheduler group lost an owner");
    assert!(entry.uses != 0, "scheduler group use underflow");
    entry.uses -= 1;
    if !entry.linked && entry.uses == 0 { groups.remove(&id) } else { None }
}

/// Even a sleepable last put may be nested under a VFS inode semaphore.
pub(super) fn retire(removed: Option<Entry>) {
    if let Some(entry) = removed {
        // GROUPS and the runqueue group offline take locks process context
        // holds without masking softirqs: retire from a worker, not the
        // RCU softirq.
        sync::queue_rcu_work(alloc::boxed::Box::new(move || retire_from_callback(Some(entry))));
    }
}

fn retire_from_callback(mut removed: Option<Entry>) {
    while let Some(entry) = removed {
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
        crate::live::runqueue::offline_group(entry.group.id());
        // A child owns one parent use through the removal of its *last* rq
        // entity. Only now can the same transition retire its parent.
        removed = put(entry.group.parent_id().expect("retiring root scheduler group"));
    }
}

impl Drop for GroupHold {
    fn drop(&mut self) { retire(put(self.0)); }
}

pub(crate) struct GroupSlot(AtomicU64);

impl GroupSlot {
    pub(crate) const fn new() -> Self { Self(AtomicU64::new(ROOT_GROUP_ID)) }

    pub(crate) fn id(&self) -> u64 { self.0.load(Ordering::Acquire) }

    /// The caller releases the displaced assignment after dropping TaskPi/rq.
    pub(crate) fn replace(&self, new: GroupHold) -> GroupHold {
        let old = self.0.swap(new.0, Ordering::AcqRel);
        core::mem::forget(new);
        GroupHold(old)
    }
}

impl Drop for GroupSlot {
    fn drop(&mut self) {
        // A zombie keeps its execution identity through its final TaskFree.
        // An arbitrary last Task observer can release it under a runqueue
        // lock. Transfer that exact logical use to the existing RCU drainer.
        let id = *self.0.get_mut();
        if id == ROOT_GROUP_ID { return; }
        if crate::preempt::in_atomic() || crate::preempt::irqs_disabled() {
            // The callback owns this slot's logical use. If final, it already
            // runs on the retirement side of the required grace period.
            sync::queue_rcu_work(alloc::boxed::Box::new(move || retire_from_callback(put(id))));
        } else {
            drop(GroupHold(id));
        }
    }
}
