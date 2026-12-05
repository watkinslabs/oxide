//! NT byte-range lock rules: own-open conflicts, exact unlock, queued
//! grants, removal by open and by process, and the cross-kind conflicts
//! with record locks of the same inode.

extern crate std;

use alloc::sync::Arc;
use std::sync::Mutex;
use super::*;
use super::super::context::FileLockContext;
use super::super::records::RecordTry;

fn range(fd: u64, pid: u32, shared: bool, start: u64, end: u64) -> LockRange { LockRange { fd, pid, shared, start, end } }

/// An exclusive request conflicts even with its own open's lock; a shared
/// one passes its own open's exclusive lock but not another open's.
#[test]
fn an_exclusive_request_conflicts_with_its_own_lock() {
    let locks = FileLockContext::new();
    assert!(matches!(locks.nt_lock(range(1, 7, false, 0, 10), None), LockGrant::Granted));
    assert!(matches!(locks.nt_lock(range(1, 7, false, 0, 10), None), LockGrant::Conflict), "nested exclusive locks never merge");
    assert!(matches!(locks.nt_lock(range(1, 7, true, 5, 6), None), LockGrant::Granted), "shared over the same open's lock");
    assert!(matches!(locks.nt_lock(range(2, 7, true, 5, 6), None), LockGrant::Conflict), "shared over another open's exclusive lock");
    assert!(matches!(locks.nt_lock(range(2, 7, false, 10, 20), None), LockGrant::Granted), "adjacent ranges do not overlap");
}

/// An unlock names one lock by its exact range; a partial range is refused
/// and never splits a lock.
#[test]
fn unlock_needs_the_exact_range() {
    let locks = FileLockContext::new();
    let _ = locks.nt_lock(range(1, 7, false, 0, 10), None);
    assert_eq!(locks.nt_unlock(1, 0, 5), Err(STATUS_RANGE_NOT_LOCKED));
    assert_eq!(locks.nt_unlock(2, 0, 10), Err(STATUS_RANGE_NOT_LOCKED), "another open's lock");
    assert_eq!(locks.nt_unlock(1, 0, 10), Ok(()));
    assert_eq!(locks.nt_unlock(1, 0, 10), Err(STATUS_RANGE_NOT_LOCKED));
}

/// A zero-length range is a lock, an exact 2^64 sum is the open end, any
/// other wrap is refused.
#[test]
fn ranges_admit_zero_length_and_the_open_end() {
    assert_eq!(lock_range(5, 0), Ok((5, 5)));
    assert_eq!(lock_range(1, u64::MAX), Ok((1, 0)));
    assert_eq!(lock_range(2, u64::MAX), Err(STATUS_INVALID_PARAMETER));
    let locks = FileLockContext::new();
    assert!(matches!(locks.nt_lock(range(1, 7, false, 100, 0), None), LockGrant::Granted));
    assert!(matches!(locks.nt_lock(range(2, 7, false, u64::MAX - 1, u64::MAX), None), LockGrant::Conflict), "the open end covers every later offset");
}

/// A queued request is granted when the conflicting lock goes; removal of
/// the holder's process clears its locks even while the open lives on.
#[test]
fn a_queued_request_is_granted_on_removal() {
    let locks = FileLockContext::new();
    let log: Arc<Mutex<alloc::vec::Vec<u32>>> = Arc::new(Mutex::new(alloc::vec::Vec::new()));
    let _ = locks.nt_lock(range(1, 7, false, 0, 10), None);
    let seen = Arc::clone(&log);
    assert!(matches!(locks.nt_lock(range(2, 8, false, 0, 10), Some(alloc::boxed::Box::new(move |status| seen.lock().unwrap().push(status)))), LockGrant::Queued(_)));
    assert!(log.lock().unwrap().is_empty());
    locks.nt_remove_process(7);
    assert_eq!(*log.lock().unwrap(), [STATUS_SUCCESS]);
    assert_eq!(locks.nt_held(), [range(2, 8, false, 0, 10)]);
    assert!(!locks.nt_involves(7));
}

/// Withdrawing a queued request completes it cancelled; closing an open
/// completes its own queued requests cancelled.
#[test]
fn withdrawn_and_closed_requests_complete_cancelled() {
    let locks = FileLockContext::new();
    let log: Arc<Mutex<alloc::vec::Vec<u32>>> = Arc::new(Mutex::new(alloc::vec::Vec::new()));
    let _ = locks.nt_lock(range(1, 7, false, 0, 10), None);
    let (first, second) = (Arc::clone(&log), Arc::clone(&log));
    let LockGrant::Queued(id) = locks.nt_lock(range(2, 8, false, 0, 10), Some(alloc::boxed::Box::new(move |status| first.lock().unwrap().push(status)))) else { panic!("queued") };
    assert!(locks.nt_withdraw(id));
    let _ = locks.nt_lock(range(3, 8, true, 0, 10), Some(alloc::boxed::Box::new(move |status| second.lock().unwrap().push(status))));
    locks.nt_remove_fd(3);
    assert_eq!(*log.lock().unwrap(), [STATUS_CANCELLED, STATUS_CANCELLED]);
    assert_eq!(locks.nt_held(), [range(1, 7, false, 0, 10)]);
}

fn record(owner: RecordOwner, l_type: i16, start: u64, end: u64) -> RecordLock { RecordLock { l_type, start, end, owner, pid: 9 } }

/// A record lock of another owner refuses an overlapping NT lock and an NT
/// lock refuses an overlapping record lock; two reads coexist.
#[test]
fn nt_and_record_locks_see_each_other() {
    let locks = FileLockContext::new();
    let fcntl = RecordOwner::Files(0x50);
    assert!(matches!(locks.try_record_lock(&record(fcntl, F_WRLCK, 0, 10)), RecordTry::Acquired { .. }));
    assert!(matches!(locks.nt_lock(range(1, 7, true, 5, 6), None), LockGrant::Conflict), "a written record refuses even a shared NT lock");
    assert!(matches!(locks.nt_lock(range(1, 7, false, 10, 20), None), LockGrant::Granted), "adjacent ranges do not overlap");
    assert_eq!(locks.try_record_lock(&record(RecordOwner::Files(0x60), F_RDLCK, 15, 16)), RecordTry::Blocked { blocker: RecordOwner::Nt }, "an exclusive NT lock refuses a read record");
    assert_eq!(locks.probe_record_lock(&record(RecordOwner::Files(0x60), F_WRLCK, 12, 13)).map(|lock| (lock.owner, lock.start, lock.end, lock.l_type)),
        Some((RecordOwner::Nt, 10, 20, F_WRLCK)), "F_GETLK reports the NT lock");
    assert!(matches!(locks.nt_lock(range(2, 8, true, 30, 40), None), LockGrant::Granted));
    assert!(matches!(locks.try_record_lock(&record(RecordOwner::Files(0x60), F_RDLCK, 35, 36)), RecordTry::Acquired { .. }), "a shared NT lock and a read record coexist");
}

/// A queued NT request is granted when the record lock refusing it goes,
/// and an NT unlock lets the record lock through.
#[test]
fn releases_cross_between_kinds() {
    let locks = FileLockContext::new();
    let log: Arc<Mutex<alloc::vec::Vec<u32>>> = Arc::new(Mutex::new(alloc::vec::Vec::new()));
    let fcntl = RecordOwner::Files(0x50);
    let _ = locks.try_record_lock(&record(fcntl, F_WRLCK, 0, RECORD_END_MAX));
    let seen = Arc::clone(&log);
    assert!(matches!(locks.nt_lock(range(1, 7, false, 0, 0), Some(alloc::boxed::Box::new(move |status| seen.lock().unwrap().push(status)))), LockGrant::Queued(_)));
    assert!(locks.remove_records_for(fcntl));
    assert_eq!(*log.lock().unwrap(), [STATUS_SUCCESS], "the record release grants the NT request");
    assert!(matches!(locks.try_record_lock(&record(fcntl, F_RDLCK, 4, 5)), RecordTry::Blocked { .. }));
    assert_eq!(locks.nt_unlock(1, 0, 0), Ok(()));
    assert!(matches!(locks.try_record_lock(&record(fcntl, F_RDLCK, 4, 5)), RecordTry::Acquired { .. }));
}
