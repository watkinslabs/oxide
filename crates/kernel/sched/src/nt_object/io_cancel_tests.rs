//! The object server's own cancellations: a thread's end retires its
//! operations except port-only ones; a process's last handle to an object
//! other processes keep retires its port-only operations.

extern crate std;

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use std::sync::Mutex;

use super::*;
use crate::nt_object::{DirWatch, DirWatchEnd, NtHandleTable, NtObjectType};

fn owner(tid: u32, port_bound: bool) -> IoOwner { IoOwner { pid: 5, tid, io_status: 0x100, port_bound, blocking: false } }

#[test]
fn a_thread_end_spares_port_only_operations() {
    assert!(IoCancel::ThreadExit { pid: 5, tid: 9 }.matches(owner(9, false)));
    assert!(!IoCancel::ThreadExit { pid: 5, tid: 9 }.matches(owner(9, true)), "a port-only operation outlives its thread");
    assert!(!IoCancel::ThreadExit { pid: 5, tid: 9 }.matches(owner(8, false)));
    assert!(IoCancel::PortClose { pid: 5 }.matches(owner(8, true)));
    assert!(!IoCancel::PortClose { pid: 5 }.matches(owner(8, false)));
    assert!(!IoCancel::PortClose { pid: 6 }.matches(owner(8, true)));
}

#[test]
fn a_synchronous_cancel_takes_only_the_threads_blocking_operations() {
    let blocking = IoOwner { blocking: true, ..owner(9, false) };
    let scope = |io_status| IoCancel::Blocking { pid: 5, tid: 9, io_status };
    assert!(scope(None).matches(blocking));
    assert!(scope(Some(0x100)).matches(blocking));
    assert!(!scope(Some(0x200)).matches(blocking), "another status block");
    assert!(!scope(None).matches(owner(9, false)), "an overlapped operation of the thread");
    assert!(!IoCancel::Blocking { pid: 5, tid: 8, io_status: None }.matches(blocking), "another thread");
}

fn watch(log: &Arc<Mutex<Vec<u32>>>, port_bound: bool) -> DirWatch {
    let log = Arc::clone(log);
    DirWatch::new(owner(9, port_bound), Box::new(move |end| {
        if let DirWatchEnd::Status(status) = end { log.lock().unwrap().push(status); }
    }))
}

/// Process A closes its last handle to a directory B still holds: A's
/// port-only wait is cancelled, its event-reported one stays.
#[test]
fn a_process_last_close_cancels_its_port_only_waits() {
    let (a, b) = (NtHandleTable::for_process(5), NtHandleTable::for_process(6));
    let directory = a.new_object(NtObjectType::File);
    let mine = a.insert(directory.clone(), 0).unwrap();
    let theirs = b.insert(directory.clone(), 0).unwrap();
    let log: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let spec = crate::nt_object::NotifySpec { filter: 1, subtree: false, want_data: true };
    directory.add_dir_watch(spec, watch(&log, true));
    directory.add_dir_watch(spec, watch(&log, false));
    assert!(a.close(mine));
    assert_eq!(*log.lock().unwrap(), [STATUS_CANCELLED]);
    assert!(directory.has_dir_watches(), "the event-reported wait stays");
    assert!(b.close(theirs));
}
