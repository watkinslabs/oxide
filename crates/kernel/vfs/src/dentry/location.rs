//! The parent and hashed component travel together when a dentry is renamed.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicPtr, Ordering};
use super::{Dentry, QStr};

pub(super) struct Binding {
    pub parent: Option<Arc<Dentry>>,
    pub name: QStr,
}

/// Holds the current binding. Hash probes can borrow it under the guard they
/// already hold for the bucket. Writers retire a replaced binding after RCU.
pub(super) struct Location(AtomicPtr<Binding>);

impl Location {
    /// Allocate the initial immutable binding. # C: O(1)
    pub fn new(parent: Option<Arc<Dentry>>, name: QStr) -> Self {
        Self(AtomicPtr::new(Box::into_raw(Box::new(Binding { parent, name }))))
    }

    /// Borrow the current binding under the caller’s RCU guard. # C: O(1)
    pub fn read<'a>(&'a self, _guard: &'a sync::RcuReadGuard) -> &'a Binding {
        // SAFETY: initialized at construction. An acquired pointer is immutable
        // and replacement defers destruction past all overlapping readers.
        unsafe { &*self.0.load(Ordering::Acquire) }
    }

    fn replace(&self, binding: Binding) {
        let next = Box::into_raw(Box::new(binding));
        let prev = self.0.swap(next, Ordering::AcqRel);
        // SAFETY: the swap transfers the original Box to this writer. The
        // callback owns the Box until its readers have quiesced.
        let retired = unsafe { Box::from_raw(prev) };
        // The binding owns a parent reference whose final dput may block.
        sync::queue_rcu_work(Box::new(move || drop(retired)));
    }
}

impl Drop for Location {
    fn drop(&mut self) {
        // SAFETY: exclusive destruction, with no readers borrowing this dentry.
        unsafe { drop(Box::from_raw(*self.0.get_mut())); }
    }
}

impl Dentry {
    /// Borrow the coherent parent/name binding under an existing RCU read
    /// section. Path renderers use this to walk the ancestry without cloning
    /// one `Arc` and one `String` per component. The returned references may
    /// not outlive `guard`; a rename retires the displaced binding only after
    /// every overlapping reader has quiesced. # C: O(1)
    pub fn parent_and_name_rcu<'a>(
        &'a self,
        guard: &'a sync::RcuReadGuard,
    ) -> (Option<&'a Arc<Dentry>>, &'a str) {
        let binding = self.location.read(guard);
        (binding.parent.as_ref(), binding.name.name())
    }

    /// Take a coherent parent/name snapshot for mount rendering and namespace
    /// mutations. The owned pair may outlive the read-side critical section.
    /// # C: O(name length)
    pub fn parent_and_name(&self) -> (Option<Arc<Dentry>>, String) {
        let guard = sync::rcu_read_lock();
        let binding = self.location.read(&guard);
        (binding.parent.clone(), String::from(binding.name.name()))
    }

    /// Publish a new parent and component as a pair. # C: O(name length) plus RCU retirement
    pub(crate) fn set_location(&self, parent: Arc<Dentry>, name: &str, hash: u32) {
        let name = QStr::with_hash(hash, name);
        self.location.replace(Binding { parent: Some(parent), name });
        self.set_flag(super::D_DISCONNECTED, false);
    }
}
