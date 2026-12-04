//! Wait-all acquires every object in one step, or none.

extern crate std;

use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::try_wait_all;
use crate::nt_object::NtHandleTable;

const TID: u64 = 0x51;

/// One object not ready: nothing is consumed.
#[test]
fn not_all_ready_consumes_nothing() {
    let table = NtHandleTable::new();
    let event = table.new_event(false, true);
    let semaphore = table.new_semaphore(0, 1);
    let objects = vec![event.clone(), semaphore.clone()];
    assert!(!try_wait_all(&objects, TID, 0, &mut [None, None]));
    assert!(event.event().unwrap().is_signaled(), "auto-reset event must keep its signal");
}

/// All ready: every object is consumed, including a mutant now owned.
#[test]
fn all_ready_consumes_every_object() {
    let table = NtHandleTable::new();
    let event = table.new_event(false, true);
    let semaphore = table.new_semaphore(1, 1);
    let mutant = table.new_mutant(None);
    let objects = vec![event.clone(), semaphore.clone(), mutant.clone()];
    assert!(try_wait_all(&objects, TID, 0, &mut [None, None, None]));
    assert!(!event.event().unwrap().is_signaled());
    assert!(!semaphore.semaphore().unwrap().is_signaled());
    assert!(!mutant.mutant().unwrap().is_signaled_for(TID + 1), "mutant owned by the waiter");
}

/// A one-permit semaphore used as a lock by a wait-all thread and a
/// single-wait thread: a wait-all that reports success without taking the
/// permit lets both threads hold it at once.
#[test]
fn wait_all_never_succeeds_without_its_permit() {
    const ROUNDS: u64 = 300_000;
    let table = NtHandleTable::new();
    let semaphore = table.new_semaphore(1, 1);
    let gate = table.new_event(true, true);
    let objects = Arc::new(vec![semaphore.clone(), gate]);
    let holders = Arc::new(AtomicU64::new(0));
    let overlaps = Arc::new(AtomicU64::new(0));
    let hold = |holders: &AtomicU64, overlaps: &AtomicU64| {
        if holders.fetch_add(1, Ordering::AcqRel) != 0 { overlaps.fetch_add(1, Ordering::Relaxed); }
        core::hint::spin_loop();
        holders.fetch_sub(1, Ordering::AcqRel);
    };
    let single = {
        let (semaphore, holders, overlaps) = (semaphore.clone(), holders.clone(), overlaps.clone());
        std::thread::spawn(move || {
            let sem = semaphore.semaphore().unwrap();
            let mut done = 0;
            while done < ROUNDS {
                if sem.try_wait() { hold(&holders, &overlaps); sem.release(1).unwrap(); done += 1; }
            }
        })
    };
    let all = {
        let (objects, semaphore, holders, overlaps) = (objects.clone(), semaphore.clone(), holders.clone(), overlaps.clone());
        std::thread::spawn(move || {
            let sem = semaphore.semaphore().unwrap();
            let mut done = 0;
            while done < ROUNDS {
                if try_wait_all(&objects, TID, 0, &mut [None, None]) {
                    hold(&holders, &overlaps);
                    // A permit the wait-all did not take overflows the release.
                    if sem.release(1).is_none() { overlaps.fetch_add(1, Ordering::Relaxed); }
                    done += 1;
                }
            }
        })
    };
    single.join().unwrap();
    all.join().unwrap();
    assert_eq!(overlaps.load(Ordering::Relaxed), 0, "a wait-all reported a permit it did not take");
}
