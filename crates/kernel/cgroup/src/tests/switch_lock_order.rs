// KI-1554: the scheduler reads a task's cgroup from the context switch with
// its runqueue lock held, while a hierarchy writer (clone3 commit, migration,
// exit) can take a runqueue lock from a wakeup in the interrupt that lands on
// it. Membership reads must therefore take no hierarchy lock, so the
// rq -> TREE edge does not exist. Each thread below models one side; a
// reader that locked `TREE` deadlocks against the writer within the run.

extern crate std;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use sync::{Runqueue, Spinlock};

use crate::state::TREE;
use crate::tree::ROOT;

const WATCHDOG: Duration = Duration::from_secs(20);
const ROUNDS: u64 = 20_000;
const TID_BASE: u64 = 0x5_1554_0000;
const LEADERS: u64 = 8;

static RQ: Spinlock<(), Runqueue> = Spinlock::new(());

#[test]
fn switch_path_membership_read_never_waits_on_hierarchy_writers() {
    let (cg_a, cg_b) = {
        let mut t = TREE.lock();
        t.mount_root();
        (t.create(ROOT, "ki1554-a").unwrap().0, t.create(ROOT, "ki1554-b").unwrap().0)
    };
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<&'static str>();

    // Hierarchy writer: fork commit, thread charge, migration and exit, each
    // taking a runqueue lock while `TREE` is held (the wakeup from the tick
    // that interrupted it).
    let wtx = tx.clone();
    std::thread::spawn(move || {
        for round in 0..ROUNDS {
            let leader = TID_BASE + round % LEADERS;
            let thread = TID_BASE + LEADERS + round % LEADERS;
            let dst = if round % 2 == 0 { cg_a } else { cg_b };
            let mut t = TREE.lock();
            t.add_proc(dst, leader).unwrap();
            t.add_thread(leader, thread);
            drop(RQ.lock());
            if round % 3 == 0 {
                t.exit_task(thread, leader);
                t.exit_task(leader, leader);
            }
            drop(t);
        }
        let _ = wtx.send("writer");
    });

    // Scheduler switch: runqueue lock held across the membership read.
    let rtx = tx.clone();
    let rstop = Arc::clone(&stop);
    std::thread::spawn(move || {
        let mut tid = TID_BASE;
        while !rstop.load(Ordering::Acquire) {
            let rq = RQ.lock();
            let cg = crate::cgroup_of(tid);
            let _ = crate::contains_task(tid);
            drop(rq);
            if !(cg == ROOT || cg == cg_a || cg == cg_b) { let _ = rtx.send("reader saw a foreign cgroup"); return; }
            tid = if tid + 1 >= TID_BASE + 2 * LEADERS { TID_BASE } else { tid + 1 };
        }
        let _ = rtx.send("reader");
    });

    assert_eq!(rx.recv_timeout(WATCHDOG), Ok("writer"),
        "hierarchy writer holding TREE must not wait on a switch-path reader");
    stop.store(true, Ordering::Release);
    assert_eq!(rx.recv_timeout(WATCHDOG), Ok("reader"), "switch-path reader completes");

    let mut t = TREE.lock();
    for leader in TID_BASE..TID_BASE + LEADERS { t.exit_task(leader + LEADERS, leader); }
    for leader in TID_BASE..TID_BASE + LEADERS { t.exit_task(leader, leader); }
    drop(t);
    assert!((TID_BASE..TID_BASE + 2 * LEADERS).all(|tid| crate::cgroup_of(tid) == ROOT && !crate::contains_task(tid)),
        "exit drops every published membership");
}
