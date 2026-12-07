use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::live::runqueue::Runqueue;
use crate::{SchedClass, SchedPolicy, Task};

const START: u64 = 1_000;
const TICK_NS: u64 = 10_000_000;

fn running_fifo() -> (Arc<Task>, Runqueue) {
    let task = Arc::new(Task::new(8_801, "fifo-account",
        SchedClass::Rt { prio: 70, policy: SchedPolicy::Fifo }));
    task.sched.se.exec_start.store(START, Ordering::Release);
    task.on_cpu.store(true, Ordering::Release);
    task.on_rq.store(true, Ordering::Release);
    let idle = Arc::new(Task::new(8_800, "idle", SchedClass::Idle));
    let rq = Runqueue::new(0, idle);
    // SAFETY: this test exclusively owns the local runqueue and both tasks.
    let _idle = unsafe { rq.swap_current(Arc::clone(&task)) };
    (task, rq)
}

#[test]
fn fifo_tick_charges_a_complete_delayed_interval_before_returning() {
    let _serial = crate::tests::common::hosted_global_test_lock();
    let (task, rq) = running_fifo();

    super::task_tick_with_clock(&task, &rq, || START + TICK_NS);
    super::task_tick_with_clock(&task, &rq, || START + 6 * TICK_NS);

    assert_eq!(task.sched.se.sum_exec_runtime.load(Ordering::Acquire), 6 * TICK_NS,
        "a delayed FIFO tick discarded uninterrupted runtime");
    assert_eq!(task.sched.se.exec_start.load(Ordering::Acquire), START + 6 * TICK_NS,
        "FIFO tick did not restart accounting before its policy return");
    assert!(!crate::preempt::resched::test_tsk_need_resched(&task),
        "runtime accounting changed FIFO's no-timeslice policy");
}

#[test]
fn fifo_tick_establishes_an_uninitialised_stamp_without_false_runtime() {
    let _serial = crate::tests::common::hosted_global_test_lock();
    let (task, rq) = running_fifo();
    task.sched.se.exec_start.store(0, Ordering::Release);

    super::task_tick_with_clock(&task, &rq, || START);
    assert_eq!(task.sched.se.sum_exec_runtime.load(Ordering::Acquire), 0);
    assert_eq!(task.sched.se.exec_start.load(Ordering::Acquire), START);

    super::task_tick_with_clock(&task, &rq, || START + 4 * TICK_NS);
    assert_eq!(task.sched.se.sum_exec_runtime.load(Ordering::Acquire), 4 * TICK_NS);
}

#[test]
fn fifo_tick_rejects_a_backward_clock_without_moving_the_stamp() {
    let _serial = crate::tests::common::hosted_global_test_lock();
    let (task, rq) = running_fifo();
    let future = START + 2 * TICK_NS;
    task.sched.se.exec_start.store(future, Ordering::Release);

    super::task_tick_with_clock(&task, &rq, || START + TICK_NS);

    assert_eq!(task.sched.se.sum_exec_runtime.load(Ordering::Acquire), 0);
    assert_eq!(task.sched.se.exec_start.load(Ordering::Acquire), future,
        "a backwards clock moved the accounting baseline backwards");
}

#[test]
fn deadline_tick_holds_owner_across_snapshot_and_store() {
    let _serial = crate::tests::common::hosted_global_test_lock();
    use alloc::sync::Arc;
    let task = Arc::new(crate::Task::new(9913, "dl-tick", crate::SchedClass::Deadline));
    let rq = crate::live::runqueue::Runqueue::new(0,
        Arc::new(crate::Task::new(9914, "idle", crate::SchedClass::Idle)));
    let params = crate::deadline::DlParams::from_request(1_000_000, 10_000_000, 10_000_000, 0);
    task.sched.dl.set_params(&params);
    task.sched.dl.store_sched(&crate::deadline::DlSched {
        runtime: 1_000_000, deadline: 10_000_000, ..Default::default()
    });
    task.sched.dl.set_exec_start(1);
    super::task_tick_with_clock(&task, &rq, || {
        assert!(rq.inner.try_lock().is_none(), "deadline tick lacks its writer serializer");
        100_001
    });
    assert_eq!(task.sched.dl.sched().runtime, 900_000);
}
