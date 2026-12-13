use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::*;
use super::nice::{HIGHEST_APP_PRIORITY, LOWEST_PRIORITY};
use crate::{SchedClass, SchedPolicy, Task, TaskState};

const NICE_0_WEIGHT: u32 = 1024;
const SLICE_NS: u64 = 1_000_000;
const UNLIMITED: u64 = crate::rlimit::INFINITY;

/// Expected nice per application level 1..=15 at reach 19, written out from
/// the linear band contract: `19 - floor((level - 1) * 38 / 14)`.
const NICE_AT_19: [i8; 15] = [19, 17, 14, 11, 9, 6, 3, 0, -2, -5, -8, -10, -13, -16, -19];

fn fair(tid: u32, name: &'static str) -> Task {
    let task = Task::new(tid, name, SchedClass::Normal { weight: NICE_0_WEIGHT });
    task.set_state(TaskState::Sleeping);
    task
}

fn unprivileged(task: &Task) {
    task.security.creds.cap_effective.store(0, Ordering::Release);
    task.set_rlimit(crate::rlimit::rlim::NICE, (0, 0));
}

/// A native process of `n` threads, each seeded through the native thread path.
fn process(base_tid: u32, n: u32) -> (Arc<crate::thread_group::ThreadGroup>, Vec<Arc<Task>>) {
    let leader = Arc::new(fair(base_tid, "nt-leader"));
    initialize_new_thread(&leader);
    let group = Arc::clone(&leader.thread_group);
    group.register_nt_sched_member(&leader);
    let mut out = alloc::vec![leader];
    for i in 1..n {
        let mut task = fair(base_tid + i, "nt-thread");
        task.join_thread_group(Arc::clone(&group));
        initialize_new_thread(&task);
        let task = Arc::new(task);
        group.register_nt_sched_member(&task);
        out.push(task);
    }
    (group, out)
}

/// Run `slices` back-to-back slices of one CPU over always-runnable tasks and
/// count how many each received. # C: O(slices · log tasks)
fn run_one_cpu(tasks: &[Arc<Task>], slices: usize) -> Vec<usize> {
    let mut inner = crate::RunqueueInner::new(0, Arc::new(Task::new(33_999, "idle", SchedClass::Idle)));
    for task in tasks {
        task.set_state(TaskState::Runnable);
        assert!(inner.enqueue(Arc::clone(task)));
    }
    let mut now = SLICE_NS;
    let mut runs = alloc::vec![0usize; tasks.len()];
    for _ in 0..slices {
        let next = inner.pick_next_task();
        let index = tasks.iter().position(|task| Arc::ptr_eq(task, &next))
            .expect("one CPU picked idle while busy tasks were runnable");
        runs[index] += 1;
        next.sched.se.exec_start.store(now, Ordering::Release);
        now += SLICE_NS;
        crate::live::schedule::settle_running_for_change(&next, &mut inner, now);
        inner.put_prev_task(next);
    }
    runs
}

#[test]
fn busy_native_thread_and_linux_fair_task_share_one_cpu() {
    let (_group, nt) = process(33_001, 1);
    let linux = Arc::new(fair(33_010, "linux-fair"));
    assert!(matches!(nt[0].sched_class(), SchedClass::Normal { .. }),
        "a native thread left the fair class");
    let runs = run_one_cpu(&[Arc::clone(&nt[0]), Arc::clone(&linux)], 400);
    assert!(runs[1] >= 100, "Linux fair task starved by a native thread: {runs:?}");
    assert!(runs[0] >= 100, "native thread starved: {runs:?}");
}

#[test]
fn starvation_harness_positive_control_detects_a_class_above_fair() {
    let above = Arc::new(Task::new(33_020, "rt-busy", SchedClass::Rt { prio: 1, policy: SchedPolicy::Fifo }));
    let linux = Arc::new(fair(33_021, "linux-fair"));
    let runs = run_one_cpu(&[above, linux], 400);
    assert_eq!(runs[1], 0, "harness no longer detects a class that outranks fair");
}

#[test]
fn realtime_native_level_stays_fair_and_lets_linux_progress() {
    let (group, nt) = process(33_030, 1);
    apply_nt_process(&group, NtProcessSchedRequest::PriorityClass {
        class: NtPriorityClass::Realtime, foreground: None, may_increase: true }).unwrap();
    assert_eq!(nt[0].nt_sched_snapshot().base_priority, NtPriorityClass::Realtime.base());
    assert!(matches!(nt[0].sched_class(), SchedClass::Normal { .. }));
    assert_eq!(nt[0].nice_value(), -19);
    let linux = Arc::new(fair(33_031, "linux-fair"));
    let runs = run_one_cpu(&[Arc::clone(&nt[0]), linux], 2_000);
    assert!(runs[1] > 0, "realtime native level starved fair work: {runs:?}");
}

#[test]
fn application_band_maps_linearly_onto_the_nice_reach() {
    for level in LOWEST_PRIORITY..=HIGHEST_APP_PRIORITY {
        assert_eq!(nice_for(level, 19), Some(NICE_AT_19[(level - 1) as usize]), "level {level}");
    }
    for level in LOW_REALTIME_PRIORITY..=31 { assert_eq!(nice_for(level, 19), Some(-19)); }
    assert_eq!((nice_for(1, 10), nice_for(8, 10), nice_for(15, 10)), (Some(10), Some(0), Some(-10)));
    assert_eq!((nice_for(1, 20), nice_for(15, 20)), (Some(20), Some(-20)));
    assert_eq!(nice_for(8, 0), None);
    let mut torn = NICE_AT_19;
    torn[8] += 1;
    assert!((LOWEST_PRIORITY..=HIGHEST_APP_PRIORITY)
        .any(|level| nice_for(level, 19) != Some(torn[(level - 1) as usize])),
        "positive control failed to detect a torn mapping table");
}

#[test]
fn nice_reach_follows_the_setpriority_permission() {
    assert_eq!(nice_limit(true, 0, 0), 19);
    assert_eq!(nice_limit(false, 40, 40), 19);
    assert_eq!(nice_limit(false, 0, UNLIMITED), 20);
    assert_eq!(nice_limit(false, 0, 40), 20);
    assert_eq!(nice_limit(false, 0, 30), 10);
    assert_eq!(nice_limit(false, 0, 21), 1);
    assert_eq!(nice_limit(false, 0, 20), 0);
    assert_eq!(nice_limit(false, 0, 0), 0);
    assert_eq!(nice_limit(false, 0, 50), 0);
}

#[test]
fn first_thread_gets_one_level_unless_boost_is_disabled() {
    assert_eq!(effective_priority(8, false, true), 9);
    assert_eq!(effective_priority(8, false, false), 8);
    assert_eq!(effective_priority(8, true, true), 8);
    assert_eq!(effective_priority(15, false, true), 15);
    assert_eq!(effective_priority(24, false, true), 24);
}

#[test]
fn privileged_process_threads_take_nice_from_their_level() {
    let (group, threads) = process(33_040, 2);
    assert_eq!((threads[0].nice_value(), threads[1].nice_value()), (-2, 0));
    assert_eq!((threads[0].nt_current_priority(), threads[1].nt_current_priority()), (9, 8));
    apply_nt_process(&group, NtProcessSchedRequest::PriorityClass {
        class: NtPriorityClass::High, foreground: None, may_increase: true }).unwrap();
    assert_eq!((threads[0].nice_value(), threads[1].nice_value()), (-16, -13));
    apply_nt_process(&group, NtProcessSchedRequest::PriorityBoost { disabled: true }).unwrap();
    assert_eq!(threads[0].nice_value(), -13);
    apply_nt_thread(&threads[1], NtThreadSchedRequest::BasePriority(-2)).unwrap();
    assert_eq!(threads[1].nt_sched_snapshot().base_priority, 11);
    assert_eq!(threads[1].nice_value(), -8);
}

#[test]
fn unprivileged_process_keeps_inherited_nice() {
    let leader = Arc::new(fair(33_050, "nt-user"));
    unprivileged(&leader);
    initialize_new_thread(&leader);
    leader.thread_group.register_nt_sched_member(&leader);
    apply_nt_process(&leader.thread_group, NtProcessSchedRequest::PriorityClass {
        class: NtPriorityClass::High, foreground: None, may_increase: false }).unwrap();
    assert_eq!(leader.nice_value(), 0, "unprivileged native priority changed nice");
    leader.set_rlimit(crate::rlimit::rlim::NICE, (0, 30));
    apply_nt_thread(&leader, NtThreadSchedRequest::BasePriority(2)).unwrap();
    assert_eq!(leader.nice_value(), -10, "positive control: RLIMIT_NICE reach was ignored");
}

#[test]
fn realtime_admission_requires_the_increase_privilege() {
    let (group, threads) = process(33_060, 1);
    let before = threads[0].nt_sched_snapshot();
    assert_eq!(apply_nt_process(&group, NtProcessSchedRequest::PriorityClass {
        class: NtPriorityClass::Realtime, foreground: None, may_increase: false }),
        Err(NtSchedError::PrivilegeNotHeld));
    assert_eq!(apply_nt_thread(&threads[0], NtThreadSchedRequest::Priority {
        priority: LOW_REALTIME_PRIORITY, may_increase: false }), Err(NtSchedError::PrivilegeNotHeld));
    assert_eq!(apply_nt_thread(&threads[0], NtThreadSchedRequest::Priority {
        priority: 32, may_increase: true }), Err(NtSchedError::InvalidPriority));
    assert_eq!(threads[0].nt_sched_snapshot(), before);
    assert_eq!(group.nt_sched_config().class, NtPriorityClass::Normal);
    apply_nt_thread(&threads[0], NtThreadSchedRequest::Priority {
        priority: LOW_REALTIME_PRIORITY, may_increase: true }).unwrap();
    assert_eq!(threads[0].nt_sched_snapshot().base_priority, LOW_REALTIME_PRIORITY,
        "positive control: a privileged realtime request was refused");
    assert!(matches!(threads[0].sched_class(), SchedClass::Normal { .. }));
}

#[test]
fn direct_priority_keeps_relative_and_new_thread_uses_process_base() {
    let (group, threads) = process(33_070, 1);
    apply_nt_thread(&threads[0], NtThreadSchedRequest::BasePriority(2)).unwrap();
    apply_nt_thread(&threads[0], NtThreadSchedRequest::Priority { priority: 12, may_increase: false }).unwrap();
    let state = threads[0].nt_sched_snapshot();
    assert_eq!((state.base_priority, state.relative_priority), (12, 2));
    apply_nt_process(&group, NtProcessSchedRequest::PriorityBoost { disabled: true }).unwrap();
    let mut child = fair(33_071, "nt-child");
    child.join_thread_group(group);
    initialize_new_thread(&child);
    let state = child.nt_sched_snapshot();
    assert_eq!((state.base_priority, state.relative_priority, state.boost_disabled), (8, 0, true));
}

#[test]
fn nt_process_affinity_has_one_group_owner() {
    let (group, threads) = process(33_072, 2);
    let requested = cpu::CpuMask::from_words(&[0b1010]);
    group.set_nt_process_affinity(requested);
    assert_eq!(group.nt_process_affinity(), requested);
    assert!(threads.iter().all(|task| task.cpus_allowed.load(Ordering::Acquire) == cpu::CpuMask::all()),
        "publishing the process mask rewrote a thread mask");
}

#[test]
fn queued_member_is_rekeyed_by_process_priority_change() {
    let _serial = crate::tests::common::hosted_global_test_lock();
    let idle = Arc::new(Task::new(33_098, "idle", SchedClass::Idle));
    // SAFETY: the hosted global lock serialises the one installed runqueue.
    unsafe { crate::live::runqueue::install_global(crate::live::runqueue::Runqueue::new(0, idle)); }
    let (group, threads) = process(33_080, 2);
    let rq = crate::live::runqueue::global().unwrap();
    {
        let mut inner = rq.inner.lock();
        for task in &threads { task.set_state(TaskState::Runnable); assert!(inner.enqueue(Arc::clone(task))); }
        rq.publish_nr_running(inner.nr_running());
    }
    apply_nt_process(&group, NtProcessSchedRequest::PriorityClass {
        class: NtPriorityClass::High, foreground: None, may_increase: true }).unwrap();
    let weights: Vec<u32> = threads.iter().map(|task| match task.sched_class() {
        SchedClass::Normal { weight } => weight, other => panic!("left fair class: {other:?}") }).collect();
    assert_eq!(weights, [crate::cputime::nice_to_weight(-16), crate::cputime::nice_to_weight(-13)]);
    assert!(threads.iter().all(|task| task.on_class_rq.load(Ordering::Acquire)));
    assert_eq!(rq.inner.lock().nr_running(), 2);
    // SAFETY: this test installed the global runqueue above.
    let _ = unsafe { crate::live::runqueue::uninstall_global() };
}
