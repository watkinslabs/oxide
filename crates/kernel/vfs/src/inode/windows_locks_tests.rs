//! NT byte-range lock rules: own-open conflicts, exact unlock, queued
//! grants, and removal by open and by process.

extern crate std;

use alloc::sync::Arc;
use std::sync::Mutex;
use super::*;

fn range(fd: u64, pid: u32, shared: bool, start: u64, end: u64) -> LockRange { LockRange { fd, pid, shared, start, end } }

/// An exclusive request conflicts even with its own open's lock; a shared
/// one passes its own open's exclusive lock but not another open's.
#[test]
fn an_exclusive_request_conflicts_with_its_own_lock() {
    let locks = WindowsLockContext::new();
    assert!(matches!(locks.lock(range(1, 7, false, 0, 10), None), LockGrant::Granted));
    assert!(matches!(locks.lock(range(1, 7, false, 0, 10), None), LockGrant::Conflict), "nested exclusive locks never merge");
    assert!(matches!(locks.lock(range(1, 7, true, 5, 6), None), LockGrant::Granted), "shared over the same open's lock");
    assert!(matches!(locks.lock(range(2, 7, true, 5, 6), None), LockGrant::Conflict), "shared over another open's exclusive lock");
    assert!(matches!(locks.lock(range(2, 7, false, 10, 20), None), LockGrant::Granted), "adjacent ranges do not overlap");
}

/// An unlock names one lock by its exact range; a partial range is refused
/// and never splits a lock.
#[test]
fn unlock_needs_the_exact_range() {
    let locks = WindowsLockContext::new();
    let _ = locks.lock(range(1, 7, false, 0, 10), None);
    assert_eq!(locks.unlock(1, 0, 5), Err(STATUS_RANGE_NOT_LOCKED));
    assert_eq!(locks.unlock(2, 0, 10), Err(STATUS_RANGE_NOT_LOCKED), "another open's lock");
    assert_eq!(locks.unlock(1, 0, 10), Ok(()));
    assert_eq!(locks.unlock(1, 0, 10), Err(STATUS_RANGE_NOT_LOCKED));
}

/// A zero-length range is a lock, an exact 2^64 sum is the open end, any
/// other wrap is refused.
#[test]
fn ranges_admit_zero_length_and_the_open_end() {
    assert_eq!(lock_range(5, 0), Ok((5, 5)));
    assert_eq!(lock_range(1, u64::MAX), Ok((1, 0)));
    assert_eq!(lock_range(2, u64::MAX), Err(STATUS_INVALID_PARAMETER));
    let locks = WindowsLockContext::new();
    assert!(matches!(locks.lock(range(1, 7, false, 100, 0), None), LockGrant::Granted));
    assert!(matches!(locks.lock(range(2, 7, false, u64::MAX - 1, u64::MAX), None), LockGrant::Conflict), "the open end covers every later offset");
}

/// A queued request is granted when the conflicting lock goes; removal of
/// the holder's process clears its locks even while the open lives on.
#[test]
fn a_queued_request_is_granted_on_removal() {
    let locks = WindowsLockContext::new();
    let log: Arc<Mutex<alloc::vec::Vec<u32>>> = Arc::new(Mutex::new(alloc::vec::Vec::new()));
    let _ = locks.lock(range(1, 7, false, 0, 10), None);
    let seen = Arc::clone(&log);
    assert!(matches!(locks.lock(range(2, 8, false, 0, 10), Some(alloc::boxed::Box::new(move |status| seen.lock().unwrap().push(status)))), LockGrant::Queued(_)));
    assert!(log.lock().unwrap().is_empty());
    locks.remove_process(7);
    assert_eq!(*log.lock().unwrap(), [STATUS_SUCCESS]);
    assert_eq!(locks.held(), [range(2, 8, false, 0, 10)]);
    assert!(!locks.involves(7));
}

/// Withdrawing a queued request completes it cancelled; closing an open
/// completes its own queued requests cancelled.
#[test]
fn withdrawn_and_closed_requests_complete_cancelled() {
    let locks = WindowsLockContext::new();
    let log: Arc<Mutex<alloc::vec::Vec<u32>>> = Arc::new(Mutex::new(alloc::vec::Vec::new()));
    let _ = locks.lock(range(1, 7, false, 0, 10), None);
    let (first, second) = (Arc::clone(&log), Arc::clone(&log));
    let LockGrant::Queued(id) = locks.lock(range(2, 8, false, 0, 10), Some(alloc::boxed::Box::new(move |status| first.lock().unwrap().push(status)))) else { panic!("queued") };
    assert!(locks.withdraw(id));
    let _ = locks.lock(range(3, 8, true, 0, 10), Some(alloc::boxed::Box::new(move |status| second.lock().unwrap().push(status))));
    locks.remove_fd(3);
    assert_eq!(*log.lock().unwrap(), [STATUS_CANCELLED, STATUS_CANCELLED]);
    assert_eq!(locks.held(), [range(1, 7, false, 0, 10)]);
}
