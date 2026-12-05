// RLIMIT_RTTIME bounds one uninterrupted real-time run: a wakeup enqueue
// restarts the accumulator (direct and wake-list activation alike), while a
// preempted put-prev requeue keeps it. Charges are applied the way the tick
// path does, as nanoseconds added to `sched.rt.timeout`.

use super::*;
use crate::live::cpu_rlimit::check_cpu_rlimits;
use crate::rlimit::rlim;
use crate::sched_enc::SCHED_FIFO;
use crate::signum::Signum;

/// RTKit's default grant: soft = hard = 200 ms, in microseconds.
const LIMIT_US: u64 = 200_000;
/// One run slice under the limit; several of them exceed it in total.
const SLICE_NS: u64 = 150_000_000;
const WAKES: usize = 6;

fn limited_fifo(tid: u32, cpu: u32) -> Arc<Task> {
    let t = fifo_task(tid, 10);
    assert_eq!(t.sched_policy_code(), SCHED_FIFO, "fixture must be SCHED_FIFO");
    t.set_rlimit(rlim::RTTIME, (LIMIT_US, LIMIT_US));
    t.cpu.store(cpu as u16, Ordering::Release);
    t.on_cpu.store(false, Ordering::Release);
    t
}

fn run_rt(t: &Task, ns: u64) { t.sched.rt.timeout.fetch_add(ns, Ordering::Relaxed); }

fn sleep_and_wake(cpus: &Cpus, cpu: u32, t: &Arc<Task>, deferred: bool) {
    let rq = cpus.get(cpu).unwrap();
    let _ = rq.inner.lock().remove(t.tid);
    t.on_rq.store(false, Ordering::Release);
    t.set_state(TaskState::Sleeping);
    assert!(t.claim_wake());
    if deferred {
        wake_list_push_selected(cpu, Arc::clone(t));
        assert!(sched_ttwu_pending(cpu, rq.current.load(Ordering::Acquire), rq));
    } else {
        place_runnable_with(&|c| cpus.get(c), cpu, Arc::clone(t), false);
    }
    assert!(t.on_class_rq.load(Ordering::Acquire), "wake was not activated");
}

#[test]
fn rt_runs_that_sleep_between_slices_are_not_killed() {
    const CPU: u32 = 190;
    let cpus = Cpus::new(&[CPU]);
    let t = limited_fifo(19_001, CPU);
    for i in 0..WAKES {
        run_rt(&t, SLICE_NS);
        assert_eq!(check_cpu_rlimits(&t), 0, "slice under the limit signalled");
        sleep_and_wake(&cpus, CPU, &t, i % 2 == 1);
        assert_eq!(t.sched.rt.timeout.load(Ordering::Acquire), 0,
            "wakeup enqueue kept the previous run's RT time");
    }
    assert!(SLICE_NS * WAKES as u64 / 1_000 > LIMIT_US, "total must exceed the limit");
    let _ = cpus.get(CPU).unwrap().inner.lock().remove(t.tid);
}

#[test]
fn one_unbroken_rt_run_past_the_hard_limit_is_killed() {
    let t = limited_fifo(19_002, 191);
    run_rt(&t, SLICE_NS);
    assert_eq!(check_cpu_rlimits(&t), 0);
    run_rt(&t, SLICE_NS);
    assert_eq!(check_cpu_rlimits(&t), Signum::Sigkill.bit());
}

#[test]
fn preempted_requeue_keeps_the_rt_run_time() {
    const CPU: u32 = 192;
    let cpus = Cpus::new(&[CPU]);
    let rq = cpus.get(CPU).unwrap();
    let t = limited_fifo(19_003, CPU);
    sleep_and_wake(&cpus, CPU, &t, false);
    run_rt(&t, SLICE_NS);
    {
        let mut inner = rq.inner.lock();
        let _ = inner.remove(t.tid);
        t.on_rq.store(true, Ordering::Release);
        inner.put_prev_task(Arc::clone(&t));
    }
    assert_eq!(t.sched.rt.timeout.load(Ordering::Acquire), SLICE_NS,
        "a preempted requeue is not a wakeup");
    run_rt(&t, SLICE_NS);
    assert_eq!(check_cpu_rlimits(&t), Signum::Sigkill.bit());
    let _ = rq.inner.lock().remove(t.tid);
}
