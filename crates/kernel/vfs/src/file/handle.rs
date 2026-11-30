//! Logical references to one stable open description.

use alloc::sync::{Arc, Weak};
use core::ops::Deref;
use super::File;

/// Clones share the logical open description. The last put transfers the
/// private description allocation to its process-context release callback.
pub type FileRef = Arc<FileHandle>;
/// A dead logical description cannot be upgraded while release is pending.
pub type WeakFile = Weak<FileHandle>;

pub struct FileHandle {
    description: Option<Arc<File>>,
}

impl FileHandle {
    /// Allocate the stable description and reserve its final-put callback. # C: O(1)
    pub(super) fn new(file: File) -> FileRef {
        Arc::new(Self { description: Some(Arc::new(file)) })
    }

    /// Mutate an unpublished, uniquely owned description during open. # C: O(1)
    pub(super) fn unpublished_mut(&mut self) -> Option<&mut File> {
        Arc::get_mut(self.description.as_mut()?)
    }
}

impl Deref for FileHandle {
    type Target = File;
    fn deref(&self) -> &File { self.description.as_deref().expect("live file handle") }
}

impl core::fmt::Debug for FileHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self.deref(), f)
    }
}

impl Drop for FileHandle {
    fn drop(&mut self) {
        if let Some(file) = self.description.take() {
            super::cleanup::retire(file);
        }
    }
}

/// The explicit synchronous final put at the unlocked close(2) boundary.
/// If another logical owner survives, its own final put chooses the executor.
/// # C: O(final file teardown)
pub fn fput_close_sync(file: FileRef) {
    if let Some(mut handle) = Arc::into_inner(file) {
        handle.description.take().expect("live file handle").finish_fput();
    }
}
