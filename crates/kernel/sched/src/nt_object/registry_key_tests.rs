use alloc::{boxed::Box, sync::Arc, vec::Vec};
use std::sync::Mutex;
use super::{NtRegistryKey, NtRegistryTransport, RegistryWatch, RegistryWatchEnd};
use crate::nt_object::{IoCancel, IoOwner, NtHandleTable, NtObject};

#[derive(Default)]
struct Transport;
impl NtRegistryTransport for Transport { fn transact(&self, _: &[u8]) -> Option<Vec<u8>> { None } }

fn key(log: &Arc<Mutex<Vec<(u64, u32)>>>) -> Arc<NtRegistryKey> {
    let closed = Arc::clone(log);
    NtRegistryKey::new(41, Arc::new(Transport), Some(Box::new(move || closed.lock().unwrap().push((0, 0)))))
}

fn watch(key: &NtRegistryKey, log: &Arc<Mutex<Vec<(u64, u32)>>>, subscription: u64, owner: IoOwner) {
    watch_through(key, log, subscription, owner, 0, 0);
}

fn watch_through(key: &NtRegistryKey, log: &Arc<Mutex<Vec<(u64, u32)>>>, subscription: u64, owner: IoOwner, table: u64, handle: u32) {
    let completed = Arc::clone(log);
    key.add_watch(RegistryWatch::new(subscription, owner, table, handle, Box::new(move |end| {
        let status = match end { RegistryWatchEnd::Notification => 0, RegistryWatchEnd::Status(status) => status };
        completed.lock().unwrap().push((subscription, status));
    })));
}

/// Closing the handle a notification was registered through ends that
/// notification, while another handle keeps the key and its other watch.
#[test]
fn closing_the_registering_handle_ends_its_notification() {
    let log = Arc::new(Mutex::new(Vec::new())); let key = key(&log);
    let table = NtHandleTable::new(); let object = NtObject::new_registry_key(41, Arc::clone(&key));
    let first = table.insert(Arc::clone(&object), 0).unwrap(); let second = table.duplicate(first, 0).unwrap();
    watch_through(&key, &log, 5, IoOwner { pid: 1, tid: 2, io_status: 3, port_bound: false, blocking: false }, table.id(), first.raw());
    watch_through(&key, &log, 6, IoOwner { pid: 1, tid: 2, io_status: 4, port_bound: false, blocking: false }, table.id(), second.raw());
    assert_eq!(table.close_with_last(first), Some(false));
    assert_eq!(*log.lock().unwrap(), [(5, super::super::STATUS_HANDLES_CLOSED)]);
    assert_eq!(key.subscriptions(), [6]);
    drop(key); drop(object); assert!(table.close(second));
}

#[test]
fn only_final_duplicate_close_drains_watches_and_service_handle() {
    let log = Arc::new(Mutex::new(Vec::new())); let key = key(&log);
    watch(&key, &log, 7, IoOwner { pid: 1, tid: 2, io_status: 3, port_bound: false, blocking: false });
    let table = NtHandleTable::new(); let object = NtObject::new_registry_key(41, key);
    let first = table.insert(Arc::clone(&object), 0).unwrap(); let second = table.duplicate(first, 0).unwrap();
    assert_eq!(table.close_with_last(first), Some(false)); assert!(log.lock().unwrap().is_empty());
    assert_eq!(table.close_with_last(second), Some(true));
    assert_eq!(*log.lock().unwrap(), [(7, super::super::STATUS_HANDLES_CLOSED), (0, 0)]);
}

#[test]
fn close_all_uses_the_same_registry_key_transition() {
    let log = Arc::new(Mutex::new(Vec::new())); let key = key(&log);
    watch(&key, &log, 8, IoOwner { pid: 1, tid: 2, io_status: 4, port_bound: false, blocking: false });
    let table = NtHandleTable::new(); table.insert(NtObject::new_registry_key(41, key), 0).unwrap();
    table.close_all();
    assert_eq!(*log.lock().unwrap(), [(8, super::super::STATUS_HANDLES_CLOSED), (0, 0)]);
}

#[test]
fn dropping_an_unpublished_key_closes_its_service_handle() {
    let log = Arc::new(Mutex::new(Vec::new()));
    drop(key(&log));
    assert_eq!(*log.lock().unwrap(), [(0, 0)]);
}

#[test]
fn watch_racing_after_final_close_is_retired_immediately() {
    let log = Arc::new(Mutex::new(Vec::new())); let key = key(&log);
    key.last_handle_closed(super::super::STATUS_HANDLES_CLOSED);
    watch(&key, &log, 11, IoOwner { pid: 1, tid: 2, io_status: 4, port_bound: false, blocking: false });
    assert_eq!(*log.lock().unwrap(), [(0, 0), (11, super::super::STATUS_HANDLES_CLOSED)]);
}

#[test]
fn cancellation_and_notification_remove_only_the_selected_watch() {
    let log = Arc::new(Mutex::new(Vec::new())); let key = key(&log);
    watch(&key, &log, 9, IoOwner { pid: 1, tid: 2, io_status: 4, port_bound: false, blocking: false });
    watch(&key, &log, 10, IoOwner { pid: 1, tid: 3, io_status: 5, port_bound: false, blocking: false });
    assert!(key.cancel(IoCancel::Thread { pid: 1, tid: 2 }, 0xc000_0120));
    assert!(key.notify(10)); assert!(!key.notify(10));
    assert_eq!(*log.lock().unwrap(), [(9, 0xc000_0120), (10, 0)]);
}

/// A notification outlives the thread that asked for it: the issuer's exit
/// cancels nothing; an explicit cancel by the same thread still does.
#[test]
fn a_watch_outlives_its_issuing_thread() {
    let log = Arc::new(Mutex::new(Vec::new())); let key = key(&log);
    watch(&key, &log, 11, IoOwner { pid: 1, tid: 2, io_status: 4, port_bound: false, blocking: false });
    assert!(!key.cancel(IoCancel::ThreadExit { pid: 1, tid: 2 }, 0xc000_0120));
    assert!(log.lock().unwrap().is_empty());
    assert!(key.notify(11));
    assert_eq!(*log.lock().unwrap(), [(11, 0)]);
}
