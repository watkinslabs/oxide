//! Directory state carried by the NT file object, shared by every handle to
//! one open: the search filter the latest query established, and the
//! pending directory-change waits (`NtNotifyChangeDirectoryFile`).
//!
//! A change wait belongs to the object, not to a handle value: it retires
//! with a change record, by cancellation, or with `STATUS_HANDLES_CLOSED`
//! when the object's last handle closes. Completion runs a closure the
//! issuer captured, which reports into the issuing process.
use alloc::{boxed::Box, vec::Vec};
use super::NtObject;
use crate::nt_object::{IoCancel, IoOwner};

/// How a directory-change wait ended.
pub enum DirWatchEnd<'a> {
    /// A dirent `leaf` changed with NT action `action`.
    Change { leaf: &'a str, action: u32 },
    /// Retired without a record (cancelled, handles closed).
    Status(u32),
}

/// One pending directory-change wait.
pub struct DirWatch {
    /// `FILE_NOTIFY_CHANGE_*` mask.
    pub filter: u32,
    /// Also reports changes in directories below the watched one.
    pub subtree: bool,
    pub owner: IoOwner,
    complete: Box<dyn FnOnce(DirWatchEnd<'_>) + Send>,
}

impl DirWatch {
    /// Wait for changes in `filter` (below the directory too when
    /// `subtree`), completed through `complete`. # C: O(1)
    pub fn new(filter: u32, subtree: bool, owner: IoOwner, complete: Box<dyn FnOnce(DirWatchEnd<'_>) + Send>) -> Self {
        Self { filter, subtree, owner, complete }
    }
    /// Retire the wait. # C: completion
    pub fn finish(self, end: DirWatchEnd<'_>) { (self.complete)(end) }
}

/// Per-object directory state. # Lk: dir_query
pub(crate) struct DirState {
    mask: Option<Option<Vec<u16>>>,
    watches: Vec<DirWatch>,
}

impl DirState {
    pub(crate) const NEW: Self = Self { mask: None, watches: Vec::new() };
}

impl NtObject {
    /// Stored filter: `None` = never queried, `Some(None)` = every entry.
    /// # C: O(mask); # Lk: dir_query
    pub fn dir_query_mask(&self) -> Option<Option<Vec<u16>>> { self.dir_query.lock().mask.clone() }
    /// Record the filter the latest query established. # C: O(1); # Lk: dir_query
    pub fn set_dir_query_mask(&self, mask: Option<Vec<u16>>) { self.dir_query.lock().mask = Some(mask); }

    /// Queue a directory-change wait on this object. # C: O(1); # Lk: dir_query
    pub fn add_dir_watch(&self, watch: DirWatch) { self.dir_query.lock().watches.push(watch); }

    /// Whether any change wait is pending. # C: O(1); # Lk: dir_query
    pub fn has_dir_watches(&self) -> bool { !self.dir_query.lock().watches.is_empty() }

    /// Whether a pending wait reports changes below the directory. # C: O(N); # Lk: dir_query
    pub fn has_subtree_dir_watches(&self) -> bool { self.dir_query.lock().watches.iter().any(|watch| watch.subtree) }

    /// Remove the waits whose filter admits `required`; a change `nested`
    /// below the directory is taken only by subtree waits.
    /// # C: O(N); # Lk: dir_query
    pub fn take_dir_watches(&self, required: u32, nested: bool) -> Vec<DirWatch> {
        let mut state = self.dir_query.lock();
        let (taken, kept) = core::mem::take(&mut state.watches).into_iter()
            .partition(|watch| watch.filter & required != 0 && (watch.subtree || !nested));
        state.watches = kept;
        taken
    }

    /// Retire every wait `cancel` selects with `status`; returns whether
    /// any was retired. Completions run after the lock drops. # C: O(N)
    pub fn cancel_dir_watches(&self, cancel: IoCancel, status: u32) -> bool {
        let taken: Vec<DirWatch> = {
            let mut state = self.dir_query.lock();
            let (taken, kept) = core::mem::take(&mut state.watches).into_iter().partition(|watch| cancel.matches(watch.owner));
            state.watches = kept;
            taken
        };
        let any = !taken.is_empty();
        for watch in taken { watch.finish(DirWatchEnd::Status(status)); }
        any
    }

    /// Last handle closed: retire every wait with `STATUS_HANDLES_CLOSED`.
    /// # C: O(N)
    pub(crate) fn close_dir_watches(&self) {
        let taken = core::mem::take(&mut self.dir_query.lock().watches);
        for watch in taken { watch.finish(DirWatchEnd::Status(crate::nt_object::pipe_uapi::STATUS_HANDLES_CLOSED)); }
    }
}

#[cfg(test)]
#[path = "dir_watch_tests.rs"]
mod tests;
