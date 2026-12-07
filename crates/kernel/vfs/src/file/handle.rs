//! Unified ownership for one stable open file description.

use alloc::sync::{Arc, Weak};
use core::{cell::UnsafeCell, mem::ManuallyDrop, ops::Deref,
    sync::atomic::{fence, AtomicUsize, Ordering}};
use super::File;

/// The one physical allocation containing the description, logical refcount,
/// weak-expiry boundary, and deferred final-put state.
pub struct FileHandle {
    logical: AtomicUsize,
    pub(crate) retirement: crate::cleanup::Link<FileHandle>,
    description: UnsafeCell<ManuallyDrop<File>>,
}

// SAFETY: the description is immutable while logical references exist. Only
// the logical 1 -> 0 winner takes it after weak upgrades have been barred.
unsafe impl Send for FileHandle {}
unsafe impl Sync for FileHandle {}

/// A logical reference to an open file description.
pub struct FileRef { inner: ManuallyDrop<Arc<FileHandle>> }

/// A lookup which expires at logical last put, before deferred teardown.
pub struct WeakFile { inner: Weak<FileHandle> }

impl FileHandle {
    /// Allocate the complete description and release state once. # C: O(1)
    pub(super) fn new(file: File) -> FileRef {
        FileRef::from_counted(Arc::new(Self {
            logical: AtomicUsize::new(1),
            retirement: super::cleanup::new_link(),
            description: UnsafeCell::new(ManuallyDrop::new(file)),
        }))
    }

    fn description(&self) -> &File {
        // SAFETY: a live FileRef proves logical > 0, so final put cannot take
        // the description during this borrow.
        unsafe { &*self.description.get() }
    }

    /// Run the sleepable release and consume the physical queue owner.
    pub fn finish_fput(self: Arc<Self>) {
        // SAFETY: only the logical 1 -> 0 owner reaches an executor. Dropping
        // in place preserves Linux's stable `struct file` address through
        // every release callback; ManuallyDrop prevents a second destruction
        // when the physical allocation is finally freed.
        unsafe { ManuallyDrop::drop(&mut *self.description.get()); }
    }
}

impl FileRef {
    fn from_counted(inner: Arc<FileHandle>) -> Self {
        Self { inner: ManuallyDrop::new(inner) }
    }

    fn inner(&self) -> &Arc<FileHandle> { &self.inner }

    fn into_raw(self) -> core::ptr::NonNull<()> {
        let mut this = ManuallyDrop::new(self);
        // SAFETY: `this` cannot run Drop; the raw pointer carries this value's
        // physical and logical reference until reconstructed.
        let inner = unsafe { ManuallyDrop::take(&mut this.inner) };
        core::ptr::NonNull::new(Arc::into_raw(inner).cast_mut().cast()).expect("Arc is non-null")
    }

    unsafe fn from_raw(ptr: core::ptr::NonNull<()>) -> Self {
        // SAFETY: caller transfers one raw FileRef owner made by into_raw.
        Self::from_counted(unsafe { Arc::from_raw(ptr.cast::<FileHandle>().as_ptr()) })
    }

    /// Retain this exact logical description as a VMA's `vm_file`, without an
    /// adapter allocation. # C: O(1)
    pub fn into_vma_file(self) -> vmm::VmaFileRef {
        unsafe fn clone_raw(ptr: core::ptr::NonNull<()>) -> core::ptr::NonNull<()> {
            // SAFETY: VmaFileRef passes a live raw FileRef owner.
            let owner = unsafe { FileRef::from_raw(ptr) };
            let cloned = owner.clone().into_raw();
            let _ = owner.into_raw();
            cloned
        }
        unsafe fn drop_raw(ptr: core::ptr::NonNull<()>) {
            // SAFETY: VmaFileRef transfers exactly one raw owner to this call.
            drop(unsafe { FileRef::from_raw(ptr) });
        }
        // SAFETY: FileRef is Send+Sync; these callbacks preserve one logical
        // and physical reference for each VmaFileRef clone and drop.
        unsafe { vmm::VmaFileRef::from_raw_owner(self.into_raw(), clone_raw, drop_raw) }
    }

    pub fn as_ptr(this: &Self) -> *const FileHandle { Arc::as_ptr(this.inner()) }
    pub fn ptr_eq(this: &Self, other: &Self) -> bool { Arc::ptr_eq(this.inner(), other.inner()) }
    pub fn strong_count(this: &Self) -> usize {
        this.inner().logical.load(Ordering::Acquire)
    }
    pub fn downgrade(this: &Self) -> WeakFile {
        WeakFile { inner: Arc::downgrade(this.inner()) }
    }

    /// Mutate the unpublished description before any clone or weak lookup. # C: O(1)
    pub(super) fn unpublished_mut(&mut self) -> Option<&mut File> {
        if Self::strong_count(self) != 1 { return None; }
        let handle = Arc::get_mut(&mut self.inner)?;
        Some(handle.description.get_mut())
    }

    /// Consume one logical owner and return the physical owner on last put.
    fn into_last(self) -> Option<Arc<FileHandle>> {
        let mut this = ManuallyDrop::new(self);
        // SAFETY: `this` cannot run Drop; move out its sole physical owner.
        let inner = unsafe { ManuallyDrop::take(&mut this.inner) };
        if inner.logical.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            Some(inner)
        } else {
            drop(inner);
            None
        }
    }
}

impl Clone for FileRef {
    fn clone(&self) -> Self {
        let inner = Arc::clone(self.inner());
        let old = inner.logical.fetch_add(1, Ordering::Relaxed);
        assert!(old < usize::MAX / 2, "file reference count overflow");
        Self::from_counted(inner)
    }
}

impl Drop for FileRef {
    fn drop(&mut self) {
        if self.inner.logical.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            // SAFETY: Drop owns this field and suppresses automatic drop.
            let inner = unsafe { ManuallyDrop::take(&mut self.inner) };
            super::cleanup::retire(inner);
        } else {
            // SAFETY: this non-final owner releases its matching physical ref.
            unsafe { ManuallyDrop::drop(&mut self.inner); }
        }
    }
}

impl Deref for FileRef {
    type Target = FileHandle;
    fn deref(&self) -> &FileHandle { self.inner() }
}

impl AsRef<File> for FileRef {
    fn as_ref(&self) -> &File { self }
}

impl WeakFile {
    pub const fn new() -> Self { Self { inner: Weak::new() } }

    /// Upgrade only while the logical description remains alive. # C: O(contention)
    pub fn upgrade(&self) -> Option<FileRef> {
        let inner = self.inner.upgrade()?;
        let logical = &inner.logical;
        let mut count = logical.load(Ordering::Acquire);
        loop {
            if count == 0 { return None; }
            assert!(count < usize::MAX / 2, "file reference count overflow");
            match logical.compare_exchange_weak(
                count, count + 1, Ordering::Acquire, Ordering::Relaxed,
            ) {
                Ok(_) => return Some(FileRef::from_counted(inner)),
                Err(current) => count = current,
            }
        }
    }

    pub fn as_ptr(&self) -> *const FileHandle { self.inner.as_ptr() }
    pub fn ptr_eq(&self, other: &Self) -> bool { Weak::ptr_eq(&self.inner, &other.inner) }
    pub fn strong_count(&self) -> usize {
        self.inner.upgrade().map_or(0, |inner| inner.logical.load(Ordering::Acquire))
    }
}

impl Clone for WeakFile {
    fn clone(&self) -> Self { Self { inner: self.inner.clone() } }
}

impl Deref for FileHandle {
    type Target = File;
    fn deref(&self) -> &File { self.description() }
}

impl core::fmt::Debug for FileHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self.description(), f)
    }
}

impl core::fmt::Debug for FileRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&**self, f)
    }
}

/// Synchronous final put at the unlocked close(2) boundary. # C: O(teardown)
pub fn fput_close_sync(file: FileRef) {
    if let Some(handle) = file.into_last() { handle.finish_fput(); }
}
