//! A dentry publishes one owned inode reference. Writers serialize the binding,
//! its type flags and the optional icache hold. Readers pin the inode under RCU.
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};
use sync::{Inode as InodeClass, Spinlock};
use crate::inode::{Inode, InodeRef};
use super::{Dentry, D_NEGATIVE, D_TYPE_MASK, type_bits_for};
use super::lifecycle::dentry_iput;

pub(super) struct InodeBinding {
    ptr: AtomicPtr<Inode>,
    counted: Spinlock<bool, InodeClass>,
}

fn raw(inode: Option<InodeRef>) -> *mut Inode {
    inode.map_or(ptr::null_mut(), |i| Arc::into_raw(i).cast_mut())
}

impl InodeBinding {
    pub(super) fn new(inode: Option<InodeRef>) -> Self {
        Self { ptr: AtomicPtr::new(raw(inode)), counted: Spinlock::new(false) }
    }
}

impl Drop for InodeBinding {
    fn drop(&mut self) {
        let ptr = *self.ptr.get_mut();
        if ptr.is_null() { return; }
        // SAFETY: exclusive final drop consumes the one Arc published by raw().
        let inode = unsafe { Arc::from_raw(ptr) };
        let counted = *self.counted.lock();
        if counted { dentry_iput(inode); }
    }
}

impl Dentry {
    /// Pin the currently published inode across a concurrent unbind. # C: O(1)
    pub fn inode(&self) -> Option<InodeRef> { self.inode_rcu_held(&sync::rcu_read_lock()) }

    /// Compare an independently pinned inode with the published binding. # C: O(1)
    pub(crate) fn references_inode(&self, inode: &InodeRef) -> bool {
        ptr::eq(self.inode.ptr.load(Ordering::Acquire), Arc::as_ptr(inode))
    }

    /// Pin the inode under a read-side guard already held by the walker. # C: O(1)
    pub(crate) fn inode_rcu_held(&self, _guard: &sync::RcuReadGuard) -> Option<InodeRef> {
        let ptr = self.inode.ptr.load(Ordering::Acquire);
        if ptr.is_null() { return None; }
        // SAFETY: replacement retains the retired Arc through a grace period.
        // This guard covers both the pointer load and the new reference.
        unsafe {
            Arc::increment_strong_count(ptr);
            Some(Arc::from_raw(ptr))
        }
    }

    /// Read the positive/negative binding without dereferencing it. # C: O(1)
    pub fn is_negative(&self) -> bool { self.inode.ptr.load(Ordering::Acquire).is_null() }

    /// Publish an uncounted inode or a negative binding. # C: O(1) plus release hooks
    pub fn set_inode(&self, inode: Option<InodeRef>) { self.replace_inode(inode, None); }

    pub(crate) fn install_inode(&self, inode: crate::InodeHold) -> bool {
        self.replace_inode(Some(inode.inode().clone()), Some(inode))
    }

    /// Publish the inode and transfer the icache hold under one writer lock.
    /// Run filesystem callbacks after releasing it. # C: O(1) plus release hooks
    pub(crate) fn replace_inode(&self, inode: Option<InodeRef>, hold: Option<crate::InodeHold>) -> bool {
        let bits = type_bits_for(&inode) | if inode.is_none() { D_NEGATIVE } else { 0 };
        let (old, held) = {
            let mut counted = self.inode.counted.lock();
            let next_counted = hold.is_some();
            if let Some(hold) = hold {
                if !self.inode.ptr.load(Ordering::Relaxed).is_null() {
                    drop(counted);
                    return false;
                }
                drop(hold.into_inode());
            }
            let next = raw(inode);
            let publish_flags = || {
                let _ = self.d_flags.fetch_update(Ordering::Release, Ordering::Relaxed,
                    |f| Some((f & !(D_TYPE_MASK | D_NEGATIVE)) | bits));
            };
            // Publish the inode before its positive type. Clear the type before
            // withdrawing the pointer on a transition to a negative binding.
            if next.is_null() { publish_flags(); }
            let old = self.inode.ptr.swap(next, Ordering::AcqRel);
            if !next.is_null() { publish_flags(); }
            (old, core::mem::replace(&mut *counted, next_counted))
        };
        if old.is_null() { return true; }
        // SAFETY: swapping out the binding transfers its sole published Arc to
        // this writer, which keeps it alive through the read-side grace period.
        let old = unsafe { Arc::from_raw(old) };
        if let Some(f) = self.d_op.and_then(|o| o.d_iput) { f(self, old.clone()); }
        if held { dentry_iput(old.clone()); }
        // The last inode reference releases filesystem-private state that
        // may block: drop it in a worker after the grace period.
        sync::queue_rcu_work(Box::new(move || drop(old)));
        true
    }

    /// Transfer a count into a positive dentry before making it visible.
    pub(crate) fn adopt_initial_hold(&self, inode: crate::InodeHold) {
        let mut counted = self.inode.counted.lock();
        debug_assert!(!*counted && self.references_inode(&inode));
        *counted = true;
        drop(inode.into_inode());
    }

    /// Acquire one icache hold on a freshly constructed positive dentry. # C: O(1)
    pub fn grab_inode_hold(&self) {
        let mut counted = self.inode.counted.lock();
        let ptr = self.inode.ptr.load(Ordering::Relaxed);
        if !*counted && !ptr.is_null() {
            // SAFETY: the writer lock pins this binding for the igrab operation.
            unsafe { (*ptr).igrab(); }
            *counted = true;
        }
    }

    /// Report whether the current binding owns an icache hold. # C: O(1)
    #[doc(hidden)]
    pub fn holds_icount(&self) -> bool { *self.inode.counted.lock() }
}
