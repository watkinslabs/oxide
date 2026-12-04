//! Directory-change waits belong to the file object, not a handle value.

extern crate std;

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use std::sync::Mutex;

use super::{DirWatch, DirWatchEnd};
use crate::nt_object::{IoCancel, IoOwner, NtHandleTable, NtObjectType};
use crate::nt_object::pipe_uapi::STATUS_HANDLES_CLOSED;

type Log = Arc<Mutex<Vec<(u32, String)>>>;

fn watch(log: &Log, filter: u32, tid: u32) -> DirWatch {
    let log = Arc::clone(log);
    DirWatch::new(filter, IoOwner { pid: 1, tid, io_status: 0x100 }, Box::new(move |end| {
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
    for w in directory.take_dir_watches(1) { w.finish(DirWatchEnd::Change { leaf: "a.txt", action: 1 }); }
    assert_eq!(*log.lock().unwrap(), [(1, String::from("a.txt"))]);
    assert!(!directory.cancel_dir_watches(IoCancel::Thread { pid: 1, tid: 7 }, 0xc000_0120));
    assert!(directory.cancel_dir_watches(IoCancel::Process { pid: 1, io_status: None }, 0xc000_0120));
    assert!(!directory.has_dir_watches());
}
