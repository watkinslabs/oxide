// Linux `ttwu_runnable`: a task preempted after publishing Sleeping and before
// its own block stays queued on its owner (`SchedMode::Preempt`). Its wake must
// complete in place on that owner — never select a second CPU, never insert a
// second tree node, never strand the task in `Waking`.

use super::*;

/// The state a preemption round leaves behind: queued in `owner`'s tree with
/// `on_rq` set, off the CPU, still Sleeping.
fn preempted_sleeper(cpus: &Cpus, tid: u32, owner: u32) -> Arc<Task> {
    let t = Arc::new(Task::new(tid, "preempted", SchedClass::Normal { weight: 1024 }));
    t.cpu.store(owner as u16, Ordering::Release);
    {
        let rq = cpus.get(owner).expect("owner installed");
        let mut inner = rq.inner.lock();
        assert!(inner.enqueue(Arc::clone(&t)));
        rq.publish_nr_running(inner.nr_running());
    }
    t.set_state(TaskState::Sleeping);
    assert!(t.on_rq.load(Ordering::Acquire) && !t.on_cpu.load(Ordering::Acquire));
    t
}

#[test]
fn local_wake_of_a_preempted_sleeper_completes_in_place() {
    const OWNER: u32 = 100;
    let cpus = Cpus::new(&[OWNER]);
    let t = preempted_sleeper(&cpus, 2101, OWNER);
    assert!(t.claim_wake());

    place_runnable_with(&|c| cpus.get(c), OWNER, Arc::clone(&t), false);

    assert_eq!(t.state(), TaskState::Runnable, "a queued wakee must not stay Waking");
    assert_eq!(cpus.trees_holding(2101), 1, "a queued wakee was inserted twice");
    assert!(!t.on_wake_list.load(Ordering::Acquire));
}

/// The waker's CPU is idle, so plain selection would choose it. A queued task
/// is woken where it is queued.
#[test]
fn remote_wake_of_a_preempted_sleeper_stays_on_its_owner() {
    const OWNER: u32 = 101;
    const WAKER: u32 = 102;
    let cpus = Cpus::new(&[OWNER, WAKER]);
    {
        // Load the owner so selection alone would move the wakee away.
        let busy = fair_task(2103, SCHED_NORMAL, 0);
        make_current(cpus.get(OWNER).expect("owner"), &busy, OWNER);
    }
    let t = preempted_sleeper(&cpus, 2102, OWNER);
    assert!(t.claim_wake());

    place_runnable_with(&|c| cpus.get(c), WAKER, Arc::clone(&t), false);

    assert_eq!(t.cpu.load(Ordering::Acquire), OWNER as u16,
        "the wake re-selected a CPU for a task already queued on its owner");
    let rq = cpus.get(OWNER).expect("owner");
    let _ = sched_ttwu_pending(OWNER, rq.current.load(Ordering::Acquire), rq);
    assert_eq!(t.state(), TaskState::Runnable);
    assert_eq!(cpus.trees_holding(2102), 1, "the queued wakee must keep exactly one node");
    assert!(!t.on_wake_list.load(Ordering::Acquire));
}

/// Hard-IRQ wakes (`force_defer`, the hrtimer path) defer to the owner's own
/// list; the owner's IRQ-tail drain completes the queued wake.
#[test]
fn irq_wake_of_a_preempted_sleeper_drains_to_runnable() {
    const OWNER: u32 = 103;
    let cpus = Cpus::new(&[OWNER]);
    let t = preempted_sleeper(&cpus, 2104, OWNER);
    assert!(t.claim_wake());

    place_runnable_with(&|c| cpus.get(c), OWNER, Arc::clone(&t), true);
    let rq = cpus.get(OWNER).expect("owner");
    let _ = service_pending_on(rq);

    assert_eq!(t.state(), TaskState::Runnable);
    assert_eq!(cpus.trees_holding(2104), 1);
}

/// A queued RT wakee is still tested against `curr` (Linux `ttwu_runnable`
/// calls `wakeup_preempt` when the task is not running).
#[test]
fn queued_rt_wakee_preempts_a_fair_current() {
    const OWNER: u32 = 104;
    let cpus = Cpus::new(&[OWNER]);
    let rq = cpus.get(OWNER).expect("owner");
    let curr = fair_task(2105, SCHED_NORMAL, 0);
    make_current(rq, &curr, OWNER);
    let t = fifo_task(2106, 19);
    t.cpu.store(OWNER as u16, Ordering::Release);
    {
        let mut inner = rq.inner.lock();
        assert!(inner.enqueue(Arc::clone(&t)));
        rq.publish_nr_running(inner.nr_running());
    }
    t.set_state(TaskState::Sleeping);
    assert!(t.claim_wake());
    assert!(!crate::preempt::need_resched_on(OWNER as usize), "anchor must start clear");

    place_runnable_with(&|c| cpus.get(c), OWNER, Arc::clone(&t), false);

    assert_eq!(t.state(), TaskState::Runnable);
    assert!(crate::preempt::need_resched_on(OWNER as usize),
        "a queued RT wakee must ask the fair current to reschedule");
}

/// Load balancing between the claim and the owner's drain: the wake-list
/// entry names the owner, so the queued wakee must stay there until the drain
/// completes it (the balancer pulled it, and the drain met a task owned by
/// another runqueue).
#[test]
fn balancer_leaves_a_preempted_sleeper_with_a_pending_wake_on_its_owner() {
    const OWNER: u32 = 105;
    const PULLER: u32 = 106;
    let cpus = Cpus::new(&[OWNER, PULLER]);
    {
        let busy = fair_task(2108, SCHED_NORMAL, 0);
        make_current(cpus.get(OWNER).expect("owner"), &busy, OWNER);
    }
    let t = preempted_sleeper(&cpus, 2107, OWNER);
    assert!(t.claim_wake());
    place_runnable_with(&|c| cpus.get(c), PULLER, Arc::clone(&t), false);
    assert!(t.on_wake_list.load(Ordering::Acquire), "remote wake must defer to the owner");

    assert!(!crate::live::balance::can_migrate_task(&t, PULLER));
    let moved = crate::live::migration::move_queued_with(&|c| cpus.get(c), &t, Some(PULLER),
        &|_| true, &mut |_, _, _| {});
    assert!(matches!(moved, crate::live::migration::MoveResult::NotQueued),
        "a task whose wake its owner still has to drain was moved");
    assert_eq!(t.cpu.load(Ordering::Acquire), OWNER as u16);

    let rq = cpus.get(OWNER).expect("owner");
    let _ = sched_ttwu_pending(OWNER, rq.current.load(Ordering::Acquire), rq);
    assert_eq!(t.state(), TaskState::Runnable);
    assert_eq!(cpus.trees_holding(2107), 1);
    assert!(crate::live::balance::can_migrate_task(&t, PULLER), "drained wakee is movable again");
}
