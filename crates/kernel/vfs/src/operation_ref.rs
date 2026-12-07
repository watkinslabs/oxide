//! Operation-table ownership: immortal static tables or dynamically owned tables.

extern crate alloc;

use alloc::sync::Arc;
use core::marker::PhantomData;
use core::ops::Deref;

const OWNED_TAG: usize = 1;

/// The two machine words in a trait-object pointer.
#[doc(hidden)]
#[derive(Clone, Copy)]
#[repr(C)]
pub struct RawOperationTable {
    data:   *const (),
    vtable: *const (),
}

/// Conversion between a VFS operation trait object and its raw ABI words.
///
/// # Safety
/// Implementations must losslessly round-trip the exact trait-object pointer.
#[doc(hidden)]
pub unsafe trait OperationTable: 'static {
    fn into_raw(value: *const Self) -> RawOperationTable;

    /// # Safety
    /// `raw` must have come from [`Self::into_raw`] and retain its provenance.
    unsafe fn from_raw(raw: RawOperationTable) -> *const Self;
}

macro_rules! operation_table {
    ($trait:path) => {
        // SAFETY: both conversions are between the two-word pointer for this
        // exact trait object and an identically laid-out pair of raw pointers.
        unsafe impl OperationTable for dyn $trait {
            fn into_raw(value: *const Self) -> RawOperationTable {
                // SAFETY: guaranteed by this implementation's invariant.
                unsafe { core::mem::transmute(value) }
            }

            unsafe fn from_raw(raw: RawOperationTable) -> *const Self {
                // SAFETY: the caller supplies words produced by `into_raw`.
                unsafe { core::mem::transmute(raw) }
            }
        }
    };
}

operation_table!(crate::InodeOps);
operation_table!(crate::FileOps);

/// A VFS operation table in the same two words as its trait-object pointer.
///
/// Kernel operation tables are normally immortal static values. Filesystems
/// that assemble a table dynamically can retain it with `Arc`; dispatch sees
/// the same trait object in either case. The low bit of the vtable word records
/// dynamic ownership. Rust vtables in the pinned kernel ABI are pointer-aligned;
/// constructors assert that property before tagging. The tag is cleared with
/// provenance-preserving pointer arithmetic before the vtable is used.
pub struct OperationRef<T: ?Sized + OperationTable> {
    raw:    RawOperationTable,
    marker: PhantomData<Arc<T>>,
}

// SAFETY: the raw words retain exactly the same shared trait object as an
// `Arc<T>` or `&'static T`; the operation trait supplies the thread-safety bound.
unsafe impl<T: ?Sized + OperationTable + Send + Sync> Send for OperationRef<T> {}
// SAFETY: dispatch is shared-only, and dynamic lifetime is protected by Arc.
unsafe impl<T: ?Sized + OperationTable + Send + Sync> Sync for OperationRef<T> {}

impl<T: ?Sized + OperationTable> OperationRef<T> {
    /// Retain an immortal operation table. # C: O(1)
    pub fn static_ref(value: &'static T) -> Self {
        let raw = T::into_raw(value as *const T);
        assert!(raw.vtable.addr() & OWNED_TAG == 0, "operation vtable alignment");
        Self { raw, marker: PhantomData }
    }

    /// Retain a dynamically owned operation table. # C: O(1)
    pub fn owned(value: Arc<T>) -> Self {
        let mut raw = T::into_raw(Arc::into_raw(value));
        assert!(raw.vtable.addr() & OWNED_TAG == 0, "operation vtable alignment");
        raw.vtable = raw.vtable.map_addr(|address| address | OWNED_TAG);
        Self { raw, marker: PhantomData }
    }

    /// Whether this reference points at an immortal table. # C: O(1)
    pub fn is_static(&self) -> bool { !self.is_owned() }

    /// Stable data pointer for identity checks. # C: O(1)
    pub fn as_ptr(&self) -> *const T {
        // SAFETY: constructors store an exact trait pointer and `raw_ptr`
        // clears only our ownership tag before reconstruction.
        unsafe { T::from_raw(self.raw_ptr()) }
    }

    fn is_owned(&self) -> bool { self.raw.vtable.addr() & OWNED_TAG != 0 }

    fn raw_ptr(&self) -> RawOperationTable {
        let mut raw = self.raw;
        raw.vtable = raw.vtable.map_addr(|address| address & !OWNED_TAG);
        raw
    }
}

impl<T: ?Sized + OperationTable> Clone for OperationRef<T> {
    fn clone(&self) -> Self {
        if self.is_owned() {
            // SAFETY: an owned reference keeps one live Arc count for this
            // exact pointer until `drop`; incrementing creates this clone's count.
            unsafe { Arc::increment_strong_count(self.as_ptr()); }
        }
        Self { raw: self.raw, marker: PhantomData }
    }
}

impl<T: ?Sized + OperationTable> Deref for OperationRef<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: static tables are immortal and owned tables retain an Arc
        // count for the lifetime of this reference.
        unsafe { &*self.as_ptr() }
    }
}

impl<T: ?Sized + OperationTable> Drop for OperationRef<T> {
    fn drop(&mut self) {
        if self.is_owned() {
            // SAFETY: `owned` installed exactly one Arc count for this value;
            // clones install their own count and each instance drops once.
            unsafe { drop(Arc::from_raw(self.as_ptr())); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DefaultFileOps, FileOps};

    #[test]
    fn representation_matches_the_trait_pointer() {
        assert_eq!(core::mem::size_of::<OperationRef<dyn FileOps>>(),
                   core::mem::size_of::<Arc<dyn FileOps>>());
    }

    #[test]
    fn owned_clone_and_drop_retain_exactly_one_count() {
        let owner: Arc<dyn FileOps> = Arc::new(DefaultFileOps);
        let witness = Arc::clone(&owner);
        let retained = OperationRef::owned(owner);
        assert_eq!(Arc::strong_count(&witness), 2);
        let clone = retained.clone();
        assert_eq!(Arc::strong_count(&witness), 3);
        drop(clone);
        assert_eq!(Arc::strong_count(&witness), 2);
        drop(retained);
        assert_eq!(Arc::strong_count(&witness), 1);
    }
}
