//! Directory-change waits belong to the file object, not a handle value.

extern crate std;

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use std::sync::Mutex;

use super::{DirWatch, DirWatchEnd};
use crate::nt_object::{IoCancel, IoOwner, NtHandleTable, NtObjectType};
use crate::nt_object::STATUS_HANDLES_CLOSED;

type Log = Arc<Mutex<Vec<(u32, String)>>>;

fn watch(log: &Log, filter: u32, tid: u32) -> DirWatch {
    let log = Arc::clone(log);
    DirWatch::new(filter, false, IoOwner { pid: 1, tid, io_status: 0x100, port_bound: false }, Box::new(move |end| {
        let entry = match end { DirWatchEnd::Change { leaf, action } => (action, String::from(leaf)), DirWatchEnd::Status(status) => (status, String::new()) };
        log.lock().unwrap().push(entry);
    }))
}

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
    directory.add_dir_watch(watch(&log, 1, 7));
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
    directory.add_dir_watch(watch(&log, 1, 7));
    table.close_all();
    assert_eq!(*log.lock().unwrap(), [(STATUS_HANDLES_CLOSED, String::new())]);
}

/// A change takes only waits whose filter admits it; cancel takes by scope.
#[test]
fn change_and_cancel_select_by_filter_and_owner() {
    let table = NtHandleTable::new();
    let directory = table.new_object(NtObjectType::File);
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    directory.add_dir_watch(watch(&log, 1, 7));
    directory.add_dir_watch(watch(&log, 2, 8));
    for w in directory.take_dir_watches(1, false) { w.finish(DirWatchEnd::Change { leaf: "a.txt", action: 1 }); }
    assert_eq!(*log.lock().unwrap(), [(1, String::from("a.txt"))]);
    assert!(!directory.cancel_dir_watches(IoCancel::Thread { pid: 1, tid: 7 }, 0xc000_0120));
    assert!(directory.cancel_dir_watches(IoCancel::Process { pid: 1, io_status: None }, 0xc000_0120));
    assert!(!directory.has_dir_watches());
}

/// A change below the watched directory is taken only by a subtree wait;
/// a change in the directory itself is taken by both.
#[test]
fn a_nested_change_reaches_only_subtree_waits() {
    let table = NtHandleTable::new();
    let directory = table.new_object(NtObjectType::File);
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let flat = watch(&log, 1, 7);
    let deep = { let log = Arc::clone(&log); DirWatch::new(1, true, IoOwner { pid: 1, tid: 8, io_status: 0x200, port_bound: false }, Box::new(move |end| {
        if let DirWatchEnd::Change { leaf, action } = end { log.lock().unwrap().push((action, String::from(leaf))); }
    })) };
    directory.add_dir_watch(flat);
    directory.add_dir_watch(deep);
    assert!(directory.has_subtree_dir_watches());
    for w in directory.take_dir_watches(1, true) { w.finish(DirWatchEnd::Change { leaf: "sub\\a.txt", action: 1 }); }
    assert_eq!(*log.lock().unwrap(), [(1, String::from("sub\\a.txt"))]);
    assert!(!directory.has_subtree_dir_watches());
    let taken = directory.take_dir_watches(1, false);
    assert_eq!(taken.len(), 1, "the flat wait stays for a change in the directory itself");
}
