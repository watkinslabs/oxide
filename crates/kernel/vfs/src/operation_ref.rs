//! Operation-table ownership: immortal static tables or dynamically owned tables.

extern crate alloc;

use alloc::sync::Arc;
use core::ops::Deref;

/// A VFS operation table.
///
/// Kernel operation tables are normally immortal static values. Filesystems
/// that assemble a table dynamically can retain it with `Arc`; dispatch sees
/// the same trait object in either case. Cloning a static table is a pointer
/// copy and never touches an allocator or refcount cache line.
pub enum OperationRef<T: ?Sized + 'static> {
    Static(&'static T),
    Owned(Arc<T>),
}

impl<T: ?Sized + 'static> OperationRef<T> {
    /// Retain an immortal operation table. # C: O(1)
    pub const fn static_ref(value: &'static T) -> Self { Self::Static(value) }

    /// Retain a dynamically owned operation table. # C: O(1)
    pub fn owned(value: Arc<T>) -> Self { Self::Owned(value) }

    /// Stable data pointer for identity checks. # C: O(1)
    pub fn as_ptr(&self) -> *const T {
        match self {
            Self::Static(value) => *value as *const T,
            Self::Owned(value) => Arc::as_ptr(value),
        }
    }
}

impl<T: ?Sized + 'static> Clone for OperationRef<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Static(value) => Self::Static(*value),
            Self::Owned(value) => Self::Owned(Arc::clone(value)),
        }
    }
}

impl<T: ?Sized + 'static> Deref for OperationRef<T> {
    type Target = T;

    fn deref(&self) -> &T {
        match self {
            Self::Static(value) => value,
            Self::Owned(value) => value,
        }
    }
}
