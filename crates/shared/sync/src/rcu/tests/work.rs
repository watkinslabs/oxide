//! `queue_rcu_work`: the RCU callback only hands the work to a process-context
//! worker, so the work may sleep without holding the invoker (RCU softirq).

use super::*;
use std::cell::Cell;
use std::collections::VecDeque as StdDeque;
use std::sync::{mpsc, Mutex};
use std::time::Duration;

std::thread_local! { static IN_CORE: Cell<bool> = const { Cell::new(false) }; }
static WORKS: Mutex<StdDeque<RcuCallback>> = Mutex::new(StdDeque::new());

fn invoke_noop() {}
fn queue_to_worker(f: RcuCallback) { WORKS.lock().unwrap().push_back(f); }

/// One core pass marked as RCU-softirq context on this thread.
fn core_pass() -> usize {
    IN_CORE.with(|c| c.set(true));
    let n = drain_once();
    IN_CORE.with(|c| c.set(false));
    n
}

fn worker(stop: StdArc<AtomicBool>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || while !stop.load(Ordering::Acquire) {
        let next = WORKS.lock().unwrap().pop_front();
        match next { Some(f) => f(), None => std::thread::sleep(Duration::from_millis(1)) }
    })
}

#[test]
fn rcu_work_runs_after_a_grace_period_in_process_context() {
    let _g = guard();
    set_core_hooks(invoke_noop, queue_to_worker);
    let (tx, rx) = mpsc::channel();
    queue_rcu_work(Box::new(move || {
        let in_core = IN_CORE.with(|c| c.get());
        std::thread::sleep(Duration::from_millis(20));
        tx.send(in_core).unwrap();
    }));
    core_pass();
    assert!(WORKS.lock().unwrap().is_empty(), "work handed over before its grace period");
    for _ in 0..4 { note_qs(); core_pass(); }
    assert_eq!(pending_callbacks(), 0, "the RCU callback retired without waiting for the work");
    let stop = StdArc::new(AtomicBool::new(false));
    let w = worker(stop.clone());
    let in_core = rx.recv_timeout(Duration::from_secs(5)).expect("worker ran the work");
    stop.store(true, Ordering::Release);
    w.join().unwrap();
    assert!(!in_core, "rcu_work ran inside RCU core processing");
}

#[test]
fn rcu_work_that_waits_for_a_grace_period_completes() {
    let _g = guard();
    set_core_hooks(invoke_noop, queue_to_worker);
    let (tx, rx) = mpsc::channel();
    queue_rcu_work(Box::new(move || { synchronize_rcu(); tx.send(()).unwrap(); }));
    let stop = StdArc::new(AtomicBool::new(false));
    let w = worker(stop.clone());
    let core_stop = stop.clone();
    let invoker = std::thread::spawn(move || while !core_stop.load(Ordering::Acquire) {
        note_qs(); core_pass(); std::thread::yield_now();
    });
    let done = rx.recv_timeout(Duration::from_secs(5)).is_ok();
    stop.store(true, Ordering::Release);
    w.join().unwrap();
    invoker.join().unwrap();
    assert!(done, "rcu_work waiting for a grace period deadlocked");
}
