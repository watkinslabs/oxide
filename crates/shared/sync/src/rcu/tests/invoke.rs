//! Grace-period completion is independent of callback invocation: a sleeping
//! callback, or one that itself waits for a grace period, must not hold every
//! period behind it (single CPU, the effectively-UP default hooks).

use super::*;
use std::sync::mpsc;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(5);

/// Spin one invoker thread until it has run `want` callbacks in total.
fn invoker(want: usize) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut ran = 0;
        while ran < want { note_qs(); ran += drain_once(); std::thread::yield_now(); }
    })
}

#[test]
fn sleeping_callback_does_not_hold_the_next_grace_period() {
    let _g = guard();
    let (entered_tx, entered_rx) = mpsc::channel();
    let release = StdArc::new(AtomicBool::new(false));
    let hold = release.clone();
    call_rcu(Box::new(move || {
        entered_tx.send(()).unwrap();
        while !hold.load(Ordering::Acquire) { std::thread::sleep(Duration::from_millis(1)); }
    }));
    let inv = invoker(1);
    entered_rx.recv_timeout(LIMIT).expect("invoker reached the sleeping callback");
    let seq0 = GP_SEQ.load(Ordering::Acquire);
    let (done_tx, done_rx) = mpsc::channel();
    let waiter = std::thread::spawn(move || { synchronize_rcu(); done_tx.send(()).unwrap(); });
    let completed = done_rx.recv_timeout(LIMIT).is_ok();
    release.store(true, Ordering::Release);
    inv.join().unwrap();
    waiter.join().unwrap();
    assert!(completed, "synchronize_rcu waited behind a sleeping callback");
    assert!(GP_SEQ.load(Ordering::Acquire) >= seq0 + 2);
}

#[test]
fn callback_that_waits_for_a_grace_period_completes() {
    let _g = guard();
    let (done_tx, done_rx) = mpsc::channel();
    call_rcu(Box::new(move || { synchronize_rcu(); done_tx.send(()).unwrap(); }));
    let inv = invoker(1);
    assert!(done_rx.recv_timeout(LIMIT).is_ok(), "nested synchronize_rcu deadlocked its own invoker");
    inv.join().unwrap();
}

#[test]
fn synchronize_rcu_never_runs_callbacks_in_the_callers_context() {
    let _g = guard();
    let ran = StdArc::new(AtomicBool::new(false));
    let r2 = ran.clone();
    call_rcu(Box::new(move || r2.store(true, Ordering::Release)));
    synchronize_rcu();
    synchronize_rcu();
    assert!(!ran.load(Ordering::Acquire), "callback ran under the synchronize_rcu caller");
    assert_eq!(invoke_probe(), None);
    drain_once();
    assert!(ran.load(Ordering::Acquire), "elapsed callback runs at the next invocation");
}
