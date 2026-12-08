//! Select: wait-all acquires every object in one step or none; wait-any
//! takes the lowest ready slot in the same step; every sync kind is waitable.

extern crate std;

use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::{waitable, Satisfied, Select, SelectOp};
use crate::nt_object::NtHandleTable;

fn try_wait_all(objects: &[Arc<crate::nt_object::NtObject>], tid: u64, now: u64, _pulses: &mut [Option<u64>]) -> bool {
    Select::new(objects.to_vec(), SelectOp::All, tid).try_satisfy(now).is_some()
}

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

/// Wait-any answers the lowest ready slot and consumes exactly that slot:
/// a later ready slot keeps its signal.
#[test]
fn wait_any_takes_only_the_lowest_ready_slot() {
    let table = NtHandleTable::new();
    let idle = table.new_event(false, false);
    let first = table.new_semaphore(1, 1);
    let second = table.new_event(false, true);
    let mut select = Select::new(vec![idle, first.clone(), second.clone()], SelectOp::Any, TID);
    assert_eq!(select.try_satisfy(0), Some(Satisfied { index: 1, abandoned: false }));
    assert!(!first.semaphore().unwrap().is_signaled());
    assert!(second.event().unwrap().is_signaled(), "only the satisfied slot is consumed");
}

/// Two wait-any selects racing for one auto-reset event: exactly one is
/// satisfied per signal, and the loser never reports a slot it did not take.
#[test]
fn racing_wait_any_never_reports_an_unconsumed_slot() {
    const ROUNDS: u64 = 200_000;
    let table = NtHandleTable::new();
    let event = table.new_event(false, false);
    let taken = Arc::new(AtomicU64::new(0));
    let racers: alloc::vec::Vec<_> = (0..2).map(|n| {
        let (event, taken) = (event.clone(), taken.clone());
        std::thread::spawn(move || {
            let mut select = Select::new(vec![event], SelectOp::Any, TID + n);
            let mut got = 0;
            while taken.load(Ordering::Acquire) < ROUNDS {
                if select.try_satisfy(0).is_some() { got += 1; taken.fetch_add(1, Ordering::AcqRel); }
            }
            got
        })
    }).collect();
    let mut sets = 0;
    while taken.load(Ordering::Acquire) < ROUNDS {
        if !event.event().unwrap().is_signaled() { event.event().unwrap().set(); sets += 1; }
    }
    let got: u64 = racers.into_iter().map(|racer| racer.join().unwrap()).sum();
    assert!(got <= sets, "a select reported more signals ({got}) than were raised ({sets})");
}

/// A keyed event, a completion port and a file-style internal sync are
/// waitable; a port satisfies a wait only while a packet is queued and
/// keeps the packet.
#[test]
fn every_sync_kind_is_waitable() {
    let table = NtHandleTable::new();
    let keyed = table.new_keyed_event();
    let port = table.new_completion_port(0);
    assert!(waitable(&keyed) && waitable(&port));
    assert!(!waitable(&table.new_object(crate::nt_object::NtObjectType::Key)), "a key has no sync");
    assert_eq!(Select::new(vec![keyed], SelectOp::Any, TID).try_satisfy(0), Some(Satisfied { index: 0, abandoned: false }));
    let mut wait_port = Select::new(vec![port.clone()], SelectOp::Any, TID);
    assert_eq!(wait_port.try_satisfy(0), None);
    port.completion().unwrap().post(crate::nt_object::NtCompletionPacket { key: 1, overlapped: 2, status: 0, information: 0 });
    assert!(wait_port.try_satisfy(0).is_some());
    assert_eq!(port.completion().unwrap().depth(), 1, "a wait does not remove the packet");
}

/// A pulse after the select began is the signal a wait-any slot claims.
#[test]
fn a_pulse_after_the_wait_began_satisfies_the_slot() {
    let table = NtHandleTable::new();
    let event = table.new_event(false, false);
    let mut select = Select::new(vec![event.clone()], SelectOp::Any, TID);
    assert!(!select.ready(0));
    event.event().unwrap().pulse();
    assert!(select.ready(0));
    assert_eq!(select.try_satisfy(0), Some(Satisfied { index: 0, abandoned: false }));
    assert_eq!(select.try_satisfy(0), None, "one pulse, one claim");
}

fn apc_queue() -> crate::nt_apc::Queue {
    let queue = crate::nt_apc::Queue::new();
    let _ = queue.push(crate::nt_apc::Apc { routine: 1, argument1: 0, argument2: 0, argument3: 0, flags: 0 });
    queue
}

/// An alertable select tests its objects before a queued APC: a signaled
/// object outranks the APC; with none signaled the APC ends the wait.
#[test]
fn objects_outrank_a_queued_apc() {
    let table = NtHandleTable::new();
    let list = Arc::new(crate::live::WaitList::new());
    let queue = apc_queue();
    let mut ready = Select::new(vec![table.new_event(false, true)], SelectOp::Any, TID);
    // SAFETY: hosted; the select is satisfied before any park.
    assert_eq!(unsafe { ready.wait(&list, 0, || 1, Some(&queue)) }, super::SelectOutcome::Satisfied(Satisfied { index: 0, abandoned: false }));
    let mut idle = Select::new(vec![table.new_event(false, false)], SelectOp::Any, TID);
    // SAFETY: hosted; the APC ends the select before any park.
    assert_eq!(unsafe { idle.wait(&list, 0, || 1, Some(&queue)) }, super::SelectOutcome::UserApc);
    // SAFETY: hosted; the deadline has passed, so the select ends before any park.
    assert_eq!(unsafe { idle.wait(&list, 5, || 9, None) }, super::SelectOutcome::TimedOut, "a non-alertable select ignores the APC");
}

/// Arming or cancelling a timer wakes every select naming it, whichever
/// process armed it, so a waiter re-reads the expiry.
#[test]
fn a_timer_set_wakes_its_watchers() {
    let table = NtHandleTable::new();
    let timer = table.new_timer(false);
    let list = Arc::new(crate::live::WaitList::new());
    let select = Select::new(vec![timer.clone()], SelectOp::Any, TID);
    let _watches = select.watch(&list);
    let blocks = timer.wait_blocks().unwrap();
    let before = blocks.woken();
    timer.timer().unwrap().set(-10_000, 0, None, crate::nt_object::TimerClock { mono_ns: 0, system_ticks: 1 });
    assert_eq!(blocks.woken(), before + 2, "set cancels then arms: both wake the watcher");
    assert_eq!(select.timer_deadline(), Some(1_000_000));
}

/// A file object's internal sync starts signaled, so a wait on the handle
/// with no I/O outstanding is satisfied and leaves it signaled.
#[test]
fn a_file_sync_is_manual_and_starts_signaled() {
    let sync = crate::nt_object::fd_sync();
    assert!(sync.is_manual_reset() && sync.is_signaled());
    assert!(sync.reset(), "reset reports the replaced state");
    assert!(!sync.set(), "set reports the replaced state");
}

struct Slot(bool);

impl super::WaitSlot for Slot {
    fn ready(&mut self, _now_ns: u64) -> bool { self.0 }
    fn deadline(&mut self) -> Option<u64> { None }
}

/// The slot after the objects answers at index `objects.len()`, after every
/// object; an abandoned mutant is reported with its slot.
#[test]
fn the_slot_after_the_objects_answers_last() {
    let table = NtHandleTable::new();
    let list = Arc::new(crate::live::WaitList::new());
    let idle = table.new_event(false, false);
    let mut select = Select::new(vec![idle.clone()], SelectOp::Any, TID);
    // SAFETY: hosted; the slot is ready before any park.
    assert_eq!(unsafe { select.wait_with(&list, 0, || 1, None, &mut Slot(true)) }, super::SelectOutcome::Satisfied(Satisfied { index: 1, abandoned: false }));
    idle.event().unwrap().set();
    // SAFETY: as above; the object is signaled.
    assert_eq!(unsafe { select.wait_with(&list, 0, || 1, None, &mut Slot(true)) }, super::SelectOutcome::Satisfied(Satisfied { index: 0, abandoned: false }), "an object outranks the slot");
    let mutant = table.new_mutant(Some(TID + 7));
    crate::nt_object::abandon_owned_mutants(TID + 7);
    let mut abandoned = Select::new(vec![table.new_event(false, false), mutant], SelectOp::Any, TID);
    // SAFETY: as above; the abandoned mutant is free.
    assert_eq!(unsafe { abandoned.wait_with(&list, 0, || 1, None, &mut Slot(true)) }, super::SelectOutcome::Satisfied(Satisfied { index: 1, abandoned: true }));
}

/// A wait-all with a slot is satisfied only while every object and the slot
/// are ready; it consumes every object, never the slot, and answers index 0.
#[test]
fn a_wait_all_slot_joins_the_set() {
    let table = NtHandleTable::new();
    let list = Arc::new(crate::live::WaitList::new());
    let (first, second) = (table.new_semaphore(1, 1), table.new_semaphore(1, 1));
    let mut select = Select::new(vec![first.clone(), second.clone()], SelectOp::All, TID);
    // SAFETY: hosted; the deadline has passed, so no pass parks.
    assert_eq!(unsafe { select.wait_with(&list, 1, || 1, None, &mut Slot(false)) }, super::SelectOutcome::TimedOut, "an idle slot holds the set");
    assert!(first.is_signaled() && second.is_signaled(), "a refused wait-all consumes nothing");
    // SAFETY: as above; every member is ready.
    assert_eq!(unsafe { select.wait_with(&list, 1, || 1, None, &mut Slot(true)) }, super::SelectOutcome::Satisfied(Satisfied { index: 0, abandoned: false }));
    assert!(!first.is_signaled() && !second.is_signaled(), "a satisfied wait-all consumes every object");
}

/// Two dispatcher waits of one process, on different objects, park on lists
/// of their own: neither registers the process list nor a list the other
/// holds, so one object's signal wakes only the wait naming that object.
#[test]
fn a_dispatcher_wait_parks_on_a_list_of_its_own() {
    let table = NtHandleTable::new();
    let events = [table.new_event(false, false), table.new_event(false, false)];
    let stop = Arc::new(AtomicU64::new(0));
    let waits: alloc::vec::Vec<_> = events.iter().cloned().enumerate().map(|(n, event)| {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut select = Select::new(vec![event], SelectOp::Any, TID + n as u64);
            // SAFETY: hosted; the deadline ends the wait once the test raises `stop`.
            unsafe { select.wait_dispatcher(1, || stop.load(Ordering::Acquire), None) }
        })
    }).collect();
    let blocks = [events[0].wait_blocks().unwrap(), events[1].wait_blocks().unwrap()];
    while blocks.iter().any(|blocks| blocks.len() == 0) { std::thread::yield_now(); }
    assert!(!blocks[0].shares_list(blocks[1]), "the two waits share a wait list");
    assert!(blocks.iter().all(|blocks| !blocks.holds(&table.waiter_list())), "a dispatcher wait parked on the process list");
    stop.store(1, Ordering::Release);
    for wait in waits { assert_eq!(wait.join().unwrap(), super::SelectOutcome::TimedOut); }
    assert!(blocks.iter().all(|blocks| blocks.len() == 0), "an ended wait leaves its registration behind");
}
