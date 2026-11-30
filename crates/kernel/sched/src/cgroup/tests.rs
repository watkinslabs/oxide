use super::*;

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use std::sync::mpsc;

fn group(name: &str) -> u64 {
    cgroup::mkdir_child(cgroup::ROOT_CGROUP, name, 0, 0).unwrap()
}

fn sleeping_task(tid: u32) -> Arc<Task> {
    let task = Arc::new(Task::new(tid, "cgroup-lifecycle-test",
        crate::SchedClass::Normal { weight: 1024 }));
    task.set_state(TaskState::Sleeping);
    task
}

#[test]
fn exit_wins_after_migration_passes_early_liveness_check() {
    let _ = cgroup::realize_tree();
    let source_name = "b3320-cgroup-exit-race-source";
    let target_name = "b3320-cgroup-exit-race-target";
    let source = group(source_name);
    let target = group(target_name);
    let task = sleeping_task(98_160);
    crate::registry::insert(&task);
    cgroup::attach_tid_into(source, task.tid as u64).unwrap();

    let (checked_tx, checked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let moving = Arc::clone(&task);
    let mover = std::thread::spawn(move || migrate_resolved_with(
        &moving, target, false, || {
            checked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        }));

    checked_rx.recv().unwrap();
    exit_task(&task);
    release_tx.send(()).unwrap();
    assert_eq!(mover.join().unwrap(), Ok(target));

    assert!(task.exiting.load(Ordering::Acquire));
    assert!(cgroup::read_file(source, "cgroup.procs").unwrap().is_empty());
    assert!(cgroup::read_file(target, "cgroup.procs").unwrap().is_empty(),
        "migration recreated canonical membership after exit");
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, source_name).unwrap();
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, target_name).unwrap();
}

#[test]
fn positive_control_migration_without_locked_revalidation_resurrects_exit() {
    let _ = cgroup::realize_tree();
    let source_name = "b3320-cgroup-exit-control-source";
    let target_name = "b3320-cgroup-exit-control-target";
    let source = group(source_name);
    let target = group(target_name);
    let tid = 98_161u64;
    cgroup::attach_tid_into(source, tid).unwrap();
    cgroup::on_exit(tid, tid);

    cgroup::migrate_process(target, tid).unwrap();
    assert_eq!(cgroup::read_file(target, "cgroup.procs").unwrap(), b"98161\n",
        "positive control did not recreate membership after exit");

    cgroup::on_exit(tid, tid);
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, source_name).unwrap();
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, target_name).unwrap();
}

#[test]
fn native_process_publication_inherits_canonical_parent_membership() {
    let _ = cgroup::realize_tree();
    let name = "b3320-native-process-membership";
    let cgid = group(name);
    let parent = 98_162u64;
    cgroup::attach_tid_into(cgid, parent).unwrap();
    let child = sleeping_task(98_163);
    child.parent_tid.store(parent as u32, Ordering::Release);
    child.set_nt_personality(true);

    crate::live::publish_new_task(&child);

    assert!(cgroup::contains_task(child.tid as u64));
    assert_eq!(cgroup::cgroup_of(child.tid as u64), cgid);
    cgroup::on_exit(child.tid as u64, child.tid as u64);
    cgroup::on_exit(parent, parent);
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, name).unwrap();
}

#[test]
fn native_thread_publication_charges_canonical_process_membership() {
    let _ = cgroup::realize_tree();
    let name = "b3320-native-thread-membership";
    let cgid = group(name);
    let leader = 98_164u64;
    cgroup::attach_tid_into(cgid, leader).unwrap();
    let thread = sleeping_task(98_165);
    thread.tgid.store(leader as u32, Ordering::Release);
    thread.set_nt_personality(true);

    crate::live::publish_new_task(&thread);

    assert!(cgroup::contains_task(thread.tid as u64));
    assert_eq!(cgroup::cgroup_of(thread.tid as u64), cgid);
    cgroup::on_exit(thread.tid as u64, leader);
    cgroup::on_exit(leader, leader);
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, name).unwrap();
}

#[test]
fn native_publication_preserves_precommitted_canonical_membership() {
    let _ = cgroup::realize_tree();
    let parent_name = "b3320-native-precommit-parent";
    let target_name = "b3320-native-precommit-target";
    let parent_cgid = group(parent_name);
    let target_cgid = group(target_name);
    let parent = 98_166u64;
    cgroup::attach_tid_into(parent_cgid, parent).unwrap();
    let child = sleeping_task(98_167);
    child.parent_tid.store(parent as u32, Ordering::Release);
    child.set_nt_personality(true);
    cgroup::attach_tid_into(target_cgid, child.tid as u64).unwrap();

    crate::live::publish_new_task(&child);

    assert_eq!(cgroup::cgroup_of(child.tid as u64), target_cgid,
        "publication replaced the already committed canonical membership");
    cgroup::on_exit(child.tid as u64, child.tid as u64);
    cgroup::on_exit(parent, parent);
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, parent_name).unwrap();
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, target_name).unwrap();
}

#[test]
fn exiting_fair_task_survives_rmdir_until_its_last_scheduling_turn() {
    use crate::live::runqueue::{self, Runqueue};
    use crate::tests::common;
    let _serial = common::hosted_global_test_lock();
    let _ = cgroup::realize_tree();
    let name = "ki-fair-exit-last-scheduling-turn";
    let id = group(name);
    let task = Arc::new(Task::new(98_170, "last-turn", crate::SchedClass::Normal { weight: 1024 }));
    cgroup::attach_tid_into(id, task.tid as u64).unwrap();
    sync_task_group(&task);
    cgroup::set_group_release_hook(release_group);
    // SAFETY: this fixture exclusively owns the hosted CPU slot.
    unsafe { runqueue::install_global(Runqueue::new(0, Arc::new(Task::new(98_171, "idle", crate::SchedClass::Idle)))); }
    let rq = runqueue::global().unwrap();
    {
        let mut inner = rq.inner.lock();
        assert!(inner.enqueue(task.clone()));
        let (current, previously_running) = inner.pick_next_task_claim();
        assert!(Arc::ptr_eq(&current, &task) && !previously_running);
    }
    exit_task(&task);
    assert!(cgroup::direct_tids(id).unwrap().is_empty());
    // A preempted do_exit still has ordinary scheduling turns ahead of it.
    rq.inner.lock().put_prev_task(task.clone());
    task.on_cpu.store(false, Ordering::Release);
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, name).unwrap();
    assert!(cgroup::node_child_id(cgroup::ROOT_CGROUP, name).is_none());
    let last = rq.inner.lock().pick_next_task();
    assert!(Arc::ptr_eq(&last, &task));
    drop(last);
    drop(task);
    sync::rcu_barrier();
    assert!(rq.inner.lock().cfs.group_shape_for_test(id).is_none(),
        "unlinked fair group survived its last scheduler owner");
    // SAFETY: no runnable fixture task remains on the hosted CPU.
    unsafe { runqueue::uninstall_global(); }
}

#[test]
fn fair_group_migration_writer_covers_canonical_and_rq_assignment() {
    use crate::tests::{common, interleave};
    let _serial = common::hosted_global_test_lock();
    let _ = cgroup::realize_tree();
    let source_name = "fair-move-before-rmdir-source";
    let target_name = "fair-move-before-rmdir-target";
    let source = group(source_name);
    let target = group(target_name);
    let task = sleeping_task(98_172);
    cgroup::attach_tid_into(source, task.tid as u64).unwrap();
    sync_task_group(&task);
    crate::registry::insert(&task);
    let schedule = interleave::schedule(&[
        ("mover", "cgroup:canonical-move"),
        ("observer", "cgroup:writer-entry"),
        ("mover", "cgroup:install-group"),
        ("observer", "cgroup:writer-acquired"),
    ]);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            interleave::actor("mover");
            assert_eq!(migrate_resolved_with(&task, target, false, || {}), Ok(source));
        });
        threads.spawn(|| {
            interleave::actor("observer");
            interleave::point("cgroup:writer-entry");
            with_group_writer(|| {
                interleave::point("cgroup:writer-acquired");
                assert_eq!(cgroup::cgroup_of(task.tid as u64), target);
                assert_eq!(task.sched.group_id(), target);
            });
            cgroup::rmdir_child(cgroup::ROOT_CGROUP, source_name).unwrap();
        });
    });
    schedule.assert_complete();
    exit_task(&task);
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, target_name).unwrap();
}

#[test]
fn fair_group_unlinked_ancestry_lives_until_task_free_not_observer_drop() {
    use crate::live::runqueue::{self, Runqueue};
    let _serial = crate::tests::common::hosted_global_test_lock();
    let _ = cgroup::realize_tree();
    let name = "fair-retired-parent";
    let parent = group(name);
    let child = cgroup::mkdir_child(parent, "leaf", 0, 0).unwrap();
    let task = sleeping_task(98_173);
    cgroup::attach_tid_into(child, task.tid as u64).unwrap();
    sync_task_group(&task);
    cgroup::set_group_release_hook(release_group);
    let idle = Arc::new(Task::new(98_174, "idle", crate::SchedClass::Idle));
    // SAFETY: this fixture exclusively owns the hosted CPU slot.
    unsafe { runqueue::install_global(Runqueue::new(0, idle)); }
    let rq = runqueue::global().unwrap();
    let observer = crate::task_group::lookup(child).unwrap();
    exit_task(&task);
    cgroup::rmdir_child(parent, "leaf").unwrap();
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, name).unwrap();
    assert!(crate::task_group::lookup(child).is_none());
    crate::live::zombies::reclaim::defer_release(task.clone());
    crate::live::zombies::reclaim::drain_released();
    assert_eq!(task.sched.group_id(), child, "TaskDead destroyed the zombie's execution identity");
    {
        let held = rq.inner.lock();
        assert!(held.cfs.group_shape_for_test(child).is_some());
        assert!(held.cfs.group_shape_for_test(parent).is_some());
    }
    drop(task);
    sync::rcu_barrier();
    let held = rq.inner.lock();
    assert!(held.cfs.group_shape_for_test(parent).is_none());
    assert!(held.cfs.group_shape_for_test(child).is_none());
    drop(observer); // A final descriptor observer can be released under the rq.
    drop(held);
    // SAFETY: all fixture references to runnable tasks have been retired.
    unsafe { runqueue::uninstall_global(); }
}

#[test]
fn fair_group_cold_rq_publishes_current_hierarchy_after_stale_seed() {
    use crate::live::runqueue::{self, Runqueue};
    let _serial = crate::tests::common::hosted_global_test_lock();
    let _ = cgroup::realize_tree();
    let stale_name = "fair-cold-seed-old";
    let later_name = "fair-cold-seed-new";
    let stale = group(stale_name);
    let seed = scheduler_group(stale);
    cgroup::set_group_release_hook(release_group);
    let idle = Arc::new(Task::new(98_175, "idle", crate::SchedClass::Idle));
    let cold = Runqueue::new(0, idle);
    assert!(cold.inner.lock().cfs.group_shape_for_test(stale).is_some());
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, stale_name).unwrap();
    let later = group(later_name);
    let _new = scheduler_group(later);
    // SAFETY: no actor can observe this privately owned CPU slot before install.
    unsafe { runqueue::install_global(cold); }
    let rq = runqueue::global().unwrap();
    let held = rq.inner.lock();
    assert!(held.cfs.group_shape_for_test(stale).is_none());
    assert!(held.cfs.group_shape_for_test(later).is_some());
    drop(seed);
    drop(held);
    cgroup::rmdir_child(cgroup::ROOT_CGROUP, later_name).unwrap();
    // SAFETY: the fixture exclusively owns the CPU slot.
    unsafe { runqueue::uninstall_global(); }
}

#[test]
fn fair_group_vfs_rmdir_retires_rq_only_from_deferred_callback() {
    use crate::live::runqueue::{self, Runqueue};
    let _serial = crate::tests::common::hosted_global_test_lock();
    let (_fs, parent) = cgroup::realize_tree();
    let name = "fair-retire-under-rmdir-lock";
    let id = group(name);
    let _descriptor = scheduler_group(id);
    cgroup::set_group_release_hook(release_group);
    let idle = Arc::new(Task::new(98_176, "idle", crate::SchedClass::Idle));
    // SAFETY: this fixture exclusively owns the hosted CPU slot.
    unsafe { runqueue::install_global(Runqueue::new(0, idle)); }
    let rq = runqueue::global().unwrap();
    {
        let _parent_lock = parent.inode_lock();
        let victim = parent.lookup(name).unwrap();
        parent.rmdir_with_victim(name, victim.inode()).unwrap();
        assert!(cgroup::node_child_id(cgroup::ROOT_CGROUP, name).is_none());
    }
    assert!(rq.inner.lock().cfs.group_shape_for_test(id).is_some(), "rmdir destroyed the fair rq entity on the VFS caller's stack");
    sync::rcu_barrier();
    assert!(rq.inner.lock().cfs.group_shape_for_test(id).is_none());
    // SAFETY: no runnable fixture task remains on this CPU.
    unsafe { runqueue::uninstall_global(); }
}
