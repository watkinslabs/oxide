//! The objects a process issued NT I/O on, and the cancellations its
//! threads' and its own end make on them.

use alloc::sync::{Arc, Weak};
use crate::nt_object::{IoCancel, NtObject};
use super::ThreadGroup;

impl ThreadGroup {
    /// Record that this process issued I/O on `object`. # C: O(N_objects)
    pub fn note_nt_io(&self, object: &Arc<NtObject>) {
        let mut objects = self.nt_io.lock();
        objects.retain(|held| held.strong_count() != 0);
        if !objects.iter().any(|held| core::ptr::eq(held.as_ptr(), Arc::as_ptr(object))) { objects.push(Arc::downgrade(object)); }
    }

    /// Cancel `scope` on every object this process issued I/O on; true
    /// when any operation matched. # C: O(N_objects × N_ops)
    pub fn cancel_nt_io(&self, scope: IoCancel) -> bool {
        let objects: alloc::vec::Vec<Weak<NtObject>> = self.nt_io.lock().clone();
        crate::nt_object::cancel_all_io(&objects, scope)
    }
}
