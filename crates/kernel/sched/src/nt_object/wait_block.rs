//! Dispatcher wait blocks. A wait parks on a list it owns (a message wait,
//! on its process's queue list); every object it names records that list
//! here for the wait's duration, and the object's signal wakes it, whichever
//! process signals, and wakes no wait that does not name the object.

use alloc::{sync::Arc, vec::Vec};
use sync::{Spinlock, TaskList as TaskListClass};
use crate::live::WaitList;
use super::NtObject;

/// Wait lists of the multi-object waits currently naming one object.
pub struct WaitBlocks {
    lists: Spinlock<Vec<Arc<WaitList>>, TaskListClass>,
    #[cfg(test)]
    woken: core::sync::atomic::AtomicUsize,
}

impl WaitBlocks {
    pub const fn new() -> Self {
        Self { lists: Spinlock::new(Vec::new()), #[cfg(test)] woken: core::sync::atomic::AtomicUsize::new(0) }
    }

    fn add(&self, list: Arc<WaitList>) { self.lists.lock().push(list); }

    fn remove(&self, list: &Arc<WaitList>) {
        let mut lists = self.lists.lock();
        if let Some(index) = lists.iter().position(|held| Arc::ptr_eq(held, list)) { lists.swap_remove(index); }
    }

    /// Wake every registered wait list outside the registry lock; answers
    /// how many were woken. # C: O(N_blocks)
    pub fn wake(&self) -> usize {
        let lists: Vec<Arc<WaitList>> = self.lists.lock().clone();
        for list in &lists { list.wake_all(); }
        #[cfg(test)]
        self.woken.fetch_add(lists.len(), core::sync::atomic::Ordering::Relaxed);
        lists.len()
    }

    /// Registered block count. # C: O(1)
    pub fn len(&self) -> usize { self.lists.lock().len() }
}

#[cfg(test)]
impl WaitBlocks {
    /// Lists woken over this registry's lifetime.
    pub fn woken(&self) -> usize { self.woken.load(core::sync::atomic::Ordering::Relaxed) }
    /// Whether `list` is registered here.
    pub fn holds(&self, list: &Arc<WaitList>) -> bool { self.lists.lock().iter().any(|held| Arc::ptr_eq(held, list)) }
    /// Whether this registry and `other` hold a list in common.
    pub fn shares_list(&self, other: &WaitBlocks) -> bool {
        let other = other.lists.lock().clone();
        self.lists.lock().iter().any(|held| other.iter().any(|list| Arc::ptr_eq(held, list)))
    }
}

impl Default for WaitBlocks { fn default() -> Self { Self::new() } }

/// One wait's registration on one object; dropping it removes exactly that
/// registration.
pub struct WaitBlock { object: Arc<NtObject>, list: Arc<WaitList> }

/// Register `list` on `object` when the object signals through wait blocks.
/// A caller rechecks readiness after registering, so a signal racing this
/// call is observed by the predicate rather than lost. # C: O(1) amortized
pub fn watch_object(object: &Arc<NtObject>, list: &Arc<WaitList>) -> Option<WaitBlock> {
    object.wait_blocks()?.add(Arc::clone(list));
    Some(WaitBlock { object: Arc::clone(object), list: Arc::clone(list) })
}

/// Register `list` on the end of the process `group` runs: the signal its
/// process object gives when the group's last thread retires, the same
/// signal a wait on a handle to that process takes. `None` once the leader
/// task is reaped, when the process has already ended. A caller rechecks
/// the block's process object after registering. # C: O(1) amortized
pub fn watch_process(group: &crate::thread_group::ThreadGroup, list: &Arc<WaitList>) -> Option<WaitBlock> {
    watch_object(&super::process_object_of(group, &group.leader_task()?), list)
}

impl WaitBlock {
    /// The object this registration watches. # C: O(1)
    pub fn object(&self) -> &Arc<NtObject> { &self.object }
}

impl Drop for WaitBlock {
    fn drop(&mut self) {
        if let Some(blocks) = self.object.wait_blocks() { blocks.remove(&self.list); }
    }
}

#[cfg(test)]
#[path = "wait_block/tests.rs"]
mod tests;
