//! One process object per process and one thread object per thread.
//!
//! Every handle to a process or thread references the same object, as the
//! object server keeps one process and one thread structure each: two opens
//! of one pid compare equal and share one handle count. The task holds the
//! identity weakly, so the object lives exactly while something references
//! it and the next open after that creates it again.
use alloc::sync::{Arc, Weak};
use sync::{Spinlock, TaskList as TaskListClass};
use crate::{thread_group::ThreadGroup, Task};
use super::{namespace, NtObject};

/// Weak slot holding a task's or thread group's canonical object, and the
/// driver-host death notice of that task or thread group.
pub struct CanonicalObject(Spinlock<Weak<NtObject>, TaskListClass>, super::driver::KernelObjectDeath);

impl CanonicalObject {
    /// An empty slot. # C: O(1)
    pub const fn new() -> Self { Self(Spinlock::new(Weak::new()), super::driver::KernelObjectDeath::new()) }
    /// Death notice of the owning task or thread group. # C: O(1)
    pub fn death(&self) -> &super::driver::KernelObjectDeath { &self.1 }
    /// The object while something references it. # C: O(1)
    pub fn existing(&self) -> Option<Arc<NtObject>> { self.0.lock().upgrade() }
    fn get_or(&self, make: impl FnOnce() -> Arc<NtObject>) -> Arc<NtObject> {
        let mut slot = self.0.lock();
        if let Some(object) = slot.upgrade() { return object; }
        let object = make();
        *slot = Arc::downgrade(&object);
        object
    }
}

impl Default for CanonicalObject { fn default() -> Self { Self::new() } }

/// The thread object of `task`. # C: O(1)
pub fn thread_object(task: &Arc<Task>) -> Arc<NtObject> {
    task.nt_object.get_or(|| NtObject::new_thread(namespace::next_object_id(), Arc::clone(task)))
}

/// The process object of the process `leader` leads. # C: O(1)
pub fn process_object(leader: &Arc<Task>) -> Arc<NtObject> {
    process_object_of(&leader.thread_group, leader)
}

/// The process object of `group` while the group lives: the one in use, or
/// a new one over its leader task (retained as a zombie until the whole
/// group is released). # C: O(1)
pub fn group_process_object(group: &ThreadGroup) -> Option<Arc<NtObject>> {
    if let Some(object) = group.nt_process_object.existing() { return Some(object); }
    group.leader_task().map(|leader| process_object_of(group, &leader))
}

/// The process object of `group`, carrying `leader` when it is created. # C: O(1)
pub fn process_object_of(group: &ThreadGroup, leader: &Arc<Task>) -> Arc<NtObject> {
    group.nt_process_object.get_or(|| NtObject::new_process(namespace::next_object_id(), Arc::clone(leader)))
}
