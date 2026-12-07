//! Process-context execution of the final file release.
use alloc::sync::Arc;
use crate::cleanup::{Deferred, Hooks, Link, Linked};
use super::FileHandle;

static DELAYED: Deferred<FileHandle> = Deferred::new();

// SAFETY: the retirement link belongs exclusively to this stable description.
unsafe impl Linked for FileHandle {
    fn link(&self) -> &Link<Self> { &self.retirement }
    fn finish(file: Arc<Self>) { file.finish_fput(); }
}

/// Install task-work admission and the fallback worker kick. # C: O(1)
pub fn set_file_cleanup_hooks(hooks: &'static Hooks<FileHandle>) { DELAYED.install(hooks); }

/// Embed the callback link in the new object. # C: O(1)
pub(super) fn new_link() -> Link<FileHandle> { DELAYED.new_link() }

/// Publish the final put to its executor. # C: O(contention)
pub(super) fn retire(file: Arc<FileHandle>) { DELAYED.retire(file); }

/// Drain one detached batch of final file puts in process context. # C: O(batch teardown)
pub fn drain_delayed_files() { drain_delayed_files_count(); }

pub(crate) fn drain_delayed_files_count() -> usize { DELAYED.drain(FileHandle::finish_fput) }
