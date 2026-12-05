//! Timer set, cancel, period and APC semantics: cancel keeps the signal, a
//! manual timer's set drops it and its period, an auto timer's set keeps an
//! unconsumed signal, a stall yields one signal and an expiry APC carrying
//! the last expiry's time, and one timer has at most one APC queued.

extern crate std;

use alloc::sync::Arc;
use super::*;

const MS: u64 = 1_000_000;
const SYSTEM: i64 = 0x01d0_0000_0000_0000;

fn clock(mono_ns: u64) -> TimerClock { TimerClock { mono_ns, system_ticks: SYSTEM } }
fn relative_ms(ms: i64) -> i64 { -(ms * 10_000) }

/// Cancel disarms but leaves a fired timer signaled.
#[test]
fn cancel_keeps_the_signal() {
    let timer = Arc::new(NtTimer::new(true));
    timer.set(relative_ms(1), 0, None, clock(0));
    let _g = dispatcher::lock();
    assert!(timer.is_signaled_locked(2 * MS));
    drop(_g);
    assert!(timer.cancel(), "cancel reports the signaled state");
    let _g = dispatcher::lock();
    assert!(timer.is_signaled_locked(3 * MS), "cancel must not unsignal a fired timer");
}

/// Re-arming a manual timer resets its signal and forces a zero period; an
/// auto-reset timer keeps a signal no wait consumed.
#[test]
fn set_resets_only_a_manual_timer() {
    let manual = Arc::new(NtTimer::new(true));
    manual.set(relative_ms(1), 5, None, clock(0));
    assert!(manual.reported_at(2 * MS));
    assert!(manual.set(relative_ms(10), 5, None, clock(2 * MS)), "set returns the previous state");
    let _g = dispatcher::lock();
    assert!(!manual.is_signaled_locked(3 * MS));
    drop(_g);
    assert_eq!(manual.deadline(), Some(12 * MS));
    let _g = dispatcher::lock();
    assert!(manual.is_signaled_locked(13 * MS));
    drop(_g);
    assert_eq!(manual.deadline(), None, "a manual timer has no period");
    let auto = Arc::new(NtTimer::new(false));
    auto.set(relative_ms(1), 0, None, clock(0));
    assert!(auto.reported_at(2 * MS));
    auto.set(relative_ms(10), 0, None, clock(2 * MS));
    let _g = dispatcher::lock();
    assert!(auto.try_wait_at_locked(3 * MS), "the unconsumed expiry survives the re-arm");
    assert!(!auto.try_wait_at_locked(4 * MS));
}

/// A periodic timer polled after several periods signals once and next
/// expires one period after the last missed expiry, not in a burst.
#[test]
fn a_stalled_period_signals_once() {
    let timer = Arc::new(NtTimer::new(false));
    timer.set(relative_ms(10), 10, None, clock(0));
    let _g = dispatcher::lock();
    assert!(timer.try_wait_at_locked(55 * MS));
    assert!(!timer.try_wait_at_locked(56 * MS), "five missed periods are one signal");
    drop(_g);
    assert_eq!(timer.deadline(), Some(60 * MS));
}

/// The expiry APC carries the routine, argument and expiry time; a second
/// expiry before collection replaces it; cancel drops it.
#[test]
fn the_expiry_apc_is_one_per_timer() {
    let timer = Arc::new(NtTimer::new(false));
    timer.set(relative_ms(10), 10, Some(TimerApc { thread: alloc::sync::Weak::new(), routine: 0x1000, argument: 0x22 }), clock(0));
    assert_eq!(timer.apc_deadline(), Some(10 * MS));
    assert_eq!(timer.take_apc(5 * MS), None);
    let apc = timer.take_apc(25 * MS).expect("expired");
    assert_eq!((apc.routine, apc.argument1), (0x1000, 0x22));
    let when = (apc.argument2 | apc.argument3 << 32) as i64;
    assert_eq!(when, -((20 * MS / 100) as i64), "the last expiry's monotonic time, negated");
    assert_eq!(timer.take_apc(26 * MS), None, "collected once");
    timer.cancel();
    assert_eq!(timer.take_apc(100 * MS), None);
    assert_eq!(timer.apc_deadline(), None);
}

/// A thread's APC queue holds at most one record per timer.
#[test]
fn the_queue_replaces_a_timer_apc() {
    let queue = crate::nt_apc::Queue::new();
    let timer = Arc::new(NtTimer::new(false));
    timer.set(relative_ms(10), 10, Some(TimerApc { thread: alloc::sync::Weak::new(), routine: 0x1000, argument: 1 }), clock(0));
    queue.add_timer(Arc::downgrade(&timer));
    assert!(queue.alertable_pending(15 * MS));
    assert!(queue.alertable_pending(25 * MS));
    assert_eq!(queue.len(), 1, "a later expiry replaces the queued APC");
    queue.remove_timer(timer.apc_owner());
    assert!(queue.is_empty());
}
