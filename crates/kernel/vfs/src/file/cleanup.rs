//! Process-context execution of the final file release.
use alloc::sync::Arc;
use crate::cleanup::{Deferred, Hooks, Link, Linked};
use super::File;

static DELAYED: Deferred<File> = Deferred::new();

// SAFETY: the retirement link belongs exclusively to this stable description.
unsafe impl Linked for File {
    fn link(&self) -> &Link<Self> { &self.retirement }
}

/// Install task-work reservation and the reserved fallback worker kick. # C: O(1)
pub fn set_file_cleanup_hooks(hooks: &'static Hooks<File>) { DELAYED.install(hooks); }

/// Reserve a callback in the new object. # C: O(1)
pub(super) fn new_link() -> Link<File> { DELAYED.new_link() }

/// Publish the final put to its executor. # C: O(contention)
pub(super) fn retire(file: Arc<File>) { DELAYED.retire(file); }

/// Drain one detached batch of final file puts in process context. # C: O(batch teardown)
pub fn drain_delayed_files() { drain_delayed_files_count(); }

pub(crate) fn drain_delayed_files_count() -> usize { DELAYED.drain(File::finish_fput) }
