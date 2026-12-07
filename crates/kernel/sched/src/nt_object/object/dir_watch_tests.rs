//! Directory-change waits belong to the file object, not a handle value.

extern crate std;

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use std::sync::Mutex;

use super::{ChangeRecord, DirWatch, DirWatchEnd, NotifySpec};
use crate::nt_object::{IoCancel, IoOwner, NtHandleTable, NtObjectType};
use crate::nt_object::STATUS_HANDLES_CLOSED;

type Log = Arc<Mutex<Vec<(u32, String)>>>;

const SPEC: NotifySpec = NotifySpec { filter: 1, subtree: false, want_data: true };

fn watch(log: &Log, _filter: u32, tid: u32) -> DirWatch {
    let log = Arc::clone(log);
    DirWatch::new(IoOwner { pid: 1, tid, io_status: 0x100, port_bound: false, blocking: false }, Box::new(move |end| {
        match end {
            DirWatchEnd::Changes(records) => for record in records { log.lock().unwrap().push((record.action, record.name.clone())); },
            DirWatchEnd::Status(status) => log.lock().unwrap().push((status, String::new())),
        }
    }))
}

fn change(name: &str) -> ChangeRecord { ChangeRecord { action: 1, cookie: 0, name: String::from(name) } }

/// Process B closing a handle with the same value as A's watched directory
/// handle leaves A's wait alone; A's last close retires it.
#[test]
fn only_the_watched_objects_last_close_retires_its_wait() {
    let (a, b) = (NtHandleTable::new(), NtHandleTable::new());
    let directory = a.new_object(NtObjectType::File);
    let first = a.insert(directory.clone(), 0).unwrap();
    let second = a.insert(directory.clone(), 0).unwrap();
    let unrelated = b.insert(b.new_object(NtObjectType::File), 0).unwrap();
    assert_eq!(first.raw(), unrelated.raw(), "the two processes' handle values collide");
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    directory.add_dir_watch(SPEC, watch(&log, 1, 7));
    assert!(b.close(unrelated));
    assert!(a.close(first));
    assert!(log.lock().unwrap().is_empty(), "another handle keeps the wait pending");
    assert!(a.close(second));
    assert_eq!(*log.lock().unwrap(), [(STATUS_HANDLES_CLOSED, String::new())]);
    assert!(!directory.has_dir_watches());
}

/// Teardown of the owning process's table retires the wait too.
#[test]
fn process_handle_teardown_retires_the_wait() {
    let table = NtHandleTable::new();
    let directory = table.new_object(NtObjectType::File);
    table.insert(directory.clone(), 0).unwrap();
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    directory.add_dir_watch(SPEC, watch(&log, 1, 7));
    table.close_all();
    assert_eq!(*log.lock().unwrap(), [(STATUS_HANDLES_CLOSED, String::new())]);
}

/// A change the directory's filter admits completes the oldest wait; one it
/// does not is dropped; cancel takes by scope.
#[test]
fn change_and_cancel_select_by_filter_and_owner() {
    let table = NtHandleTable::new();
    let directory = table.new_object(NtObjectType::File);
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    directory.add_dir_watch(SPEC, watch(&log, 1, 7));
    directory.add_dir_watch(SPEC, watch(&log, 1, 8));
    directory.dir_changed(2, false, change("ignored"));
    assert!(log.lock().unwrap().is_empty(), "a class the filter excludes is not reported");
    directory.dir_changed(1, false, change("a.txt"));
    assert_eq!(*log.lock().unwrap(), [(1, String::from("a.txt"))]);
    assert!(!directory.cancel_dir_watches(IoCancel::Thread { pid: 1, tid: 7 }, 0xc000_0120), "the oldest wait already retired");
    assert!(directory.cancel_dir_watches(IoCancel::Process { pid: 1, io_status: None }, 0xc000_0120));
    assert!(!directory.has_dir_watches());
}

/// Changes between waits are queued from the first wait on; the next wait
/// takes every one at once.
#[test]
fn changes_between_waits_are_kept() {
    let table = NtHandleTable::new();
    let directory = table.new_object(NtObjectType::File);
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    directory.dir_changed(1, false, change("before"));
    directory.add_dir_watch(SPEC, watch(&log, 1, 7));
    assert!(log.lock().unwrap().is_empty(), "nothing is kept before the first wait");
    directory.dir_changed(1, false, change("first"));
    directory.dir_changed(1, false, change("second"));
    directory.dir_changed(1, false, change("third"));
    directory.add_dir_watch(SPEC, watch(&log, 1, 7));
    assert_eq!(*log.lock().unwrap(), [(1, String::from("first")), (1, String::from("second")), (1, String::from("third"))]);
}

/// A change below the directory is kept only when the first wait asked for
/// the subtree.
#[test]
fn a_nested_change_needs_a_subtree_spec() {
    let table = NtHandleTable::new();
    let (flat, deep) = (table.new_object(NtObjectType::File), table.new_object(NtObjectType::File));
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    flat.add_dir_watch(SPEC, watch(&log, 1, 7));
    deep.add_dir_watch(NotifySpec { subtree: true, ..SPEC }, watch(&log, 1, 8));
    flat.dir_changed(1, true, change("sub\\a.txt"));
    deep.dir_changed(1, true, change("sub\\a.txt"));
    assert_eq!(*log.lock().unwrap(), [(1, String::from("sub\\a.txt"))]);
    assert!(flat.has_dir_watches() && !deep.has_dir_watches());
}
