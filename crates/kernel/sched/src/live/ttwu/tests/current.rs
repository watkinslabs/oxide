use super::*;

/// A peer may claim a current task after it published Sleeping but before its
/// `schedule()` removes it. The owner consumes the stale list entry without
/// waiting for its own switch-off.
#[test]
fn target_drain_completes_a_current_task_wake_without_waiting_on_itself() {
    const CPU: u32 = 62;
    let cpus = Cpus::new(&[CPU]);
    let rq = cpus.get(CPU).expect("test cpu installed");
    let t = parked_but_still_running(2011, CPU);
    assert!(t.claim_wake());
    wake_list_push_selected(CPU, Arc::clone(&t));

    assert!(!sched_ttwu_pending(CPU, Arc::as_ptr(&t) as *mut Task, rq));
    assert_eq!(t.state(), TaskState::Runnable);
    assert!(!t.on_rq.load(Ordering::Acquire));
    assert!(!t.on_wake_list.load(Ordering::Acquire));
}

#[test]
fn switch_and_migration_leave_unconsumed_wake_on_its_owner() {
    const OWNER: u32 = 175;
    const OTHER: u32 = 176;
    let cpus = Cpus::new(&[OWNER, OTHER]);
    let owner = cpus.get(OWNER).unwrap();
    let task = parked_but_still_running(8801, OWNER);
    task.on_rq.store(true, Ordering::Release);
    assert!(task.claim_wake());
    place_runnable_with(&|cpu| cpus.get(cpu), OTHER, Arc::clone(&task), false);
    assert!(task.on_wake_list.load(Ordering::Acquire));

    if task.switch_requeues() {
        owner.inner.lock().put_prev_task(Arc::clone(&task));
    } else {
        task.on_rq.store(false, Ordering::Release);
    }
    task.on_cpu.store(false, Ordering::Release);
    let moved = crate::live::migration::move_queued_with(&|cpu| cpus.get(cpu), &task,
        Some(OTHER), &|cpu| cpus.get(cpu).is_some(), &mut |_, _, _| {});
    assert!(matches!(moved, crate::live::migration::MoveResult::NotQueued),
        "a peer migrated a task while its first CPU still owned the wake");
    assert!(sched_ttwu_pending(OWNER, owner.current.load(Ordering::Acquire), owner));
    assert_eq!(task.state(), TaskState::Runnable);
    assert!(task.switch_requeues());
}

#[test]
fn repeated_placement_preserves_cancelled_waits_wake_owner() {
    const OWNER: u32 = 177;
    const OTHER: u32 = 178;
    let cpus = Cpus::new(&[OWNER, OTHER]);
    let task = parked_but_still_running(8802, OWNER);
    assert!(task.claim_wake());
    place_runnable_with(&|cpu| cpus.get(cpu), OTHER, Arc::clone(&task), false);
    task.set_state(TaskState::Runnable);
    assert!(!task.switch_requeues(), "canceling a park does not unlink its deferred wake");
    task.set_state(TaskState::Sleeping);
    assert!(!task.claim_wake());
    task.on_cpu.store(false, Ordering::Release);
    cpus.get(OWNER).unwrap().nr_running.store(1, Ordering::Release);
    place_runnable_with(&|cpu| cpus.get(cpu), OTHER, Arc::clone(&task), false);
    assert_eq!(task.cpu.load(Ordering::Acquire), OWNER as u16);
    let owner = cpus.get(OWNER).unwrap();
    assert!(sched_ttwu_pending(OWNER, owner.current.load(Ordering::Acquire), owner));
    assert!(task.switch_requeues());
    assert_eq!(cpus.trees_holding(task.tid), 1);
}

#[test]
fn park_and_cancel_preserve_a_claim_before_its_list_node_is_visible() {
    const OWNER: u32 = 179;
    let task = parked_but_still_running(8803, OWNER);
    assert!(task.claim_wake());
    assert!(!task.on_wake_list.load(Ordering::Acquire));

    task.set_state(TaskState::Runnable);
    assert_eq!(task.state(), TaskState::Waking, "wait cancellation displaced the wake producer");
    task.set_sleep_state(crate::WaitState::Interruptible);
    assert_eq!(task.state(), TaskState::Waking, "reparking displaced the wake producer");
    assert!(!task.switch_requeues());
    let cpus = Cpus::new(&[OWNER]);
    place_runnable_with(&|cpu| cpus.get(cpu), OWNER, Arc::clone(&task), false);
    let owner = cpus.get(OWNER).unwrap();
    assert!(!sched_ttwu_pending(OWNER, Arc::as_ptr(&task) as *mut Task, owner));
    assert!(task.switch_requeues());
    task.set_sleep_state(crate::WaitState::Interruptible);
    assert_eq!(task.state(), TaskState::Sleeping);
}
