//! Directory state carried by the NT file object, shared by every handle to
//! one open: the directory search (filter, snapshot, position), and the
//! directory's change notification (`NtNotifyChangeDirectoryFile`).
//!
//! The first change wait fixes the directory's filter, subtree flag and
//! whether records are kept; from then on every matching change is queued
//! on the object, between waits too. A wait finding queued records takes
//! them all at once; otherwise the next change completes the oldest pending
//! wait with every record queued by then. A wait retires with records, by
//! cancellation, or with `STATUS_HANDLES_CLOSED` at the object's last close.
use alloc::{boxed::Box, collections::VecDeque, string::String, vec::Vec};
use super::NtObject;
use crate::nt_object::{IoCancel, IoOwner};

/// One queued change: `FILE_ACTION_*`, the rename cookie pairing an old
/// name with its new one (0: none), and the name below the directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangeRecord { pub action: u32, pub cookie: u32, pub name: String }

/// How a directory-change wait ended.
pub enum DirWatchEnd<'a> {
    /// Changes queued since the last wait took records (none when records
    /// are not kept).
    Changes(&'a [ChangeRecord]),
    /// Retired without records (cancelled, handles closed).
    Status(u32),
}

/// What a directory reports, fixed by its first change wait.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NotifySpec {
    /// `FILE_NOTIFY_CHANGE_*` mask.
    pub filter: u32,
    /// Also reports changes in directories below the watched one.
    pub subtree: bool,
    /// Records are kept (the first wait gave a buffer).
    pub want_data: bool,
}

/// One pending directory-change wait.
pub struct DirWatch {
    pub owner: IoOwner,
    complete: Box<dyn FnOnce(DirWatchEnd<'_>) + Send>,
}

impl DirWatch {
    /// A wait completed through `complete`. # C: O(1)
    pub fn new(owner: IoOwner, complete: Box<dyn FnOnce(DirWatchEnd<'_>) + Send>) -> Self { Self { owner, complete } }
    /// Retire the wait. # C: completion
    pub fn finish(self, end: DirWatchEnd<'_>) { (self.complete)(end) }
}

/// One directory entry of a search snapshot: its name and generated 8.3
/// alias (empty when the name is already a legal 8.3 name).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirName { pub long: String, pub short: Vec<u16> }

/// A directory search: the filter the snapshot was taken with, the
/// snapshot (`.`/`..` first, then sorted), and the next entry to return.
/// Independent of the file position.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DirSearch { pub mask: Option<Vec<u16>>, pub names: Vec<DirName>, pub pos: usize }

/// Per-object directory state. # Lk: dir_query
pub(crate) struct DirState {
    search: Option<DirSearch>,
    spec: Option<NotifySpec>,
    /// A change arrived that no wait has taken yet.
    changed: bool,
    records: VecDeque<ChangeRecord>,
    watches: VecDeque<DirWatch>,
}

impl DirState {
    pub(crate) const NEW: Self = Self { search: None, spec: None, changed: false, records: VecDeque::new(), watches: VecDeque::new() };
}

impl NtObject {
    /// Take the directory search for one query (`None` = never searched);
    /// the query reads the directory and stats entries without the lock and
    /// hands the search back with `put_dir_search`. # C: O(1); # Lk: dir_query
    pub fn take_dir_search(&self) -> Option<DirSearch> { self.dir_query.lock().search.take() }
    /// Store the search a query advanced. # C: O(1); # Lk: dir_query
    pub fn put_dir_search(&self, search: DirSearch) { self.dir_query.lock().search = Some(search); }

    /// Queue a change wait; the first one fixes `spec`. A change already
    /// queued completes it at once. # C: O(records); # Lk: dir_query
    pub fn add_dir_watch(&self, spec: NotifySpec, watch: DirWatch) {
        let ready = {
            let mut state = self.dir_query.lock();
            if state.spec.is_none() { state.spec = Some(spec); }
            if !state.changed { state.watches.push_back(watch); return; }
            state.changed = false;
            (watch, Vec::from(core::mem::take(&mut state.records)))
        };
        ready.0.finish(DirWatchEnd::Changes(&ready.1));
    }

    /// What this directory reports, once a wait fixed it. # C: O(1)
    pub fn dir_notify_spec(&self) -> Option<NotifySpec> { self.dir_query.lock().spec }

    /// Whether any change wait is pending. # C: O(1); # Lk: dir_query
    pub fn has_dir_watches(&self) -> bool { !self.dir_query.lock().watches.is_empty() }

    /// A change of class `filter` happened to `name` (`nested`: below the
    /// directory). Queued when the spec admits it; the oldest pending wait
    /// then takes every queued record. # C: O(records)
    pub fn dir_changed(&self, filter: u32, nested: bool, record: ChangeRecord) {
        let ready = {
            let mut state = self.dir_query.lock();
            let Some(spec) = state.spec else { return };
            if spec.filter & filter == 0 || (nested && !spec.subtree) { return; }
            if spec.want_data { state.records.push_back(record); }
            state.changed = true;
            let Some(watch) = state.watches.pop_front() else { return };
            state.changed = false;
            (watch, Vec::from(core::mem::take(&mut state.records)))
        };
        ready.0.finish(DirWatchEnd::Changes(&ready.1));
    }

    /// Retire every wait `cancel` selects with `status`; returns whether
    /// any was retired. Completions run after the lock drops. # C: O(N)
    pub fn cancel_dir_watches(&self, cancel: IoCancel, status: u32) -> bool {
        let taken: Vec<DirWatch> = {
            let mut state = self.dir_query.lock();
            let (taken, kept): (Vec<DirWatch>, Vec<DirWatch>) = core::mem::take(&mut state.watches).into_iter().partition(|watch| cancel.matches(watch.owner));
            state.watches = kept.into();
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
        for watch in taken { watch.finish(DirWatchEnd::Status(crate::nt_object::STATUS_HANDLES_CLOSED)); }
    }
}

#[cfg(test)]
#[path = "dir_watch_tests.rs"]
mod tests;
