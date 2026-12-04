// The `SIGNAL_GROUP_EXIT` latch driven through the REAL `ThreadGroup`, not the
// pure arbitration alone: the atomic latch, its interaction with the live
// count, and the status a reaper would read back.

use alloc::sync::Arc;

use crate::exit::status::{from_exit_code, wait_status};
use crate::pid::PidIdentity;
use crate::signum::{killed_status, Signum};
use crate::thread_group::ThreadGroup;
use crate::thread_group::NT_WINDOWS_MILESTONE_INITIAL;

const fn wifexited(s: i32) -> bool { s & 0x7f == 0 }
const fn wexitstatus(s: i32) -> i32 { (s >> 8) & 0xff }
const fn wifsignaled(s: i32) -> bool { ((s & 0x7f) + 1) >> 1 > 0 }
const fn wtermsig(s: i32) -> i32 { s & 0x7f }

fn group(threads: u32) -> ThreadGroup {
    let g = ThreadGroup::new(Arc::new(PidIdentity::new(4242)));
    for _ in 1..threads { g.commit_member(); }
    g
}

#[test]
fn a_fresh_group_has_no_latched_exit_code() {
    assert_eq!(group(1).group_exit_status(), None);
}

#[test]
fn windows_milestone_state_is_process_local() {
    let first = ThreadGroup::new(Arc::new(PidIdentity::new(5001)));
    let second = ThreadGroup::new(Arc::new(PidIdentity::new(5002)));

    assert_eq!(first.nt_windows_milestone.load(core::sync::atomic::Ordering::Relaxed), NT_WINDOWS_MILESTONE_INITIAL);
    assert_eq!(second.nt_windows_milestone.load(core::sync::atomic::Ordering::Relaxed), NT_WINDOWS_MILESTONE_INITIAL);
    first.nt_windows_milestone.store(NT_WINDOWS_MILESTONE_INITIAL + 1, core::sync::atomic::Ordering::Release);
    assert_eq!(first.nt_windows_milestone.load(core::sync::atomic::Ordering::Acquire), NT_WINDOWS_MILESTONE_INITIAL + 1);
    assert_eq!(second.nt_windows_milestone.load(core::sync::atomic::Ordering::Acquire), NT_WINDOWS_MILESTONE_INITIAL);
}

#[test]
fn exit_group_from_a_non_leader_makes_the_whole_group_report_its_code() {
    let g = group(3);

    // Worker thread calls exit_group(7).
    let worker = g.group_exit(from_exit_code(7));
    assert!(worker.zap, "the latch winner owes zap_other_threads");

    // Leader and the other worker are felled by that SIGKILL and re-enter
    // do_group_exit with killed_status(SIGKILL).
    for _ in 0..2 {
        let felled = g.group_exit(killed_status(Signum::Sigkill as u32));
        assert!(!felled.zap, "a latch loser must not re-zap");
        assert_eq!(felled.status, worker.status);
    }

    let st = wait_status(g.group_exit_status().expect("group exit latched"));
    assert!(wifexited(st), "waitpid must see WIFEXITED, not killed-by-SIGKILL");
    assert!(!wifsignaled(st));
    assert_eq!(wexitstatus(st), 7);
}

#[test]
fn a_fatal_signal_in_a_worker_is_what_the_parent_sees() {
    let g = group(2);
    g.group_exit(killed_status(Signum::Sigsegv as u32));
    g.group_exit(killed_status(Signum::Sigkill as u32));
    let st = wait_status(g.group_exit_status().unwrap());
    assert!(wifsignaled(st));
    assert_eq!(wtermsig(st), Signum::Sigsegv as i32);
}

#[test]
fn a_non_final_thread_exiting_plainly_leaves_the_group_alive() {
    let g = group(3);
    g.latch_final_exit(from_exit_code(9));
    assert_eq!(g.group_exit_status(), None, "pthread_exit must not kill the process");
    assert_eq!(g.live_count(), 3);
}

#[test]
fn the_final_thread_exiting_plainly_publishes_its_own_code() {
    let g = group(1);
    g.latch_final_exit(from_exit_code(9));
    assert_eq!(wexitstatus(wait_status(g.group_exit_status().unwrap())), 9);
}

#[test]
fn the_final_thread_cannot_overwrite_an_existing_group_code() {
    let g = group(1);
    g.group_exit(from_exit_code(2));
    g.latch_final_exit(killed_status(Signum::Sigkill as u32));
    assert_eq!(wexitstatus(wait_status(g.group_exit_status().unwrap())), 2);
}

#[test]
fn the_leader_stays_a_deferred_zombie_until_every_thread_has_retired() {
    use crate::task::{SchedClass, Task};
    use crate::thread_group::ExitDisposition;

    // The leader keeps the group `Task::new` built for it; CLONE_THREAD
    // members join that one, exactly as `copy_process` does.
    let leader = Arc::new(Task::new(100, "leader", SchedClass::Normal { weight: 1024 }));
    let group = Arc::clone(&leader.thread_group);
    let workers: alloc::vec::Vec<Arc<Task>> = (0..2).map(|i| {
        let mut t = Task::new(101 + i, "worker", SchedClass::Normal { weight: 1024 });
        t.join_thread_group(Arc::clone(&group));
        group.commit_member();
        Arc::new(t)
    }).collect();
    assert_eq!(group.live_count(), 3);

    // The leader exits first — its zombie must NOT be published yet, or the
    // parent could reap and free a process whose threads are still running.
    assert!(matches!(group.finish_exit(Arc::clone(&leader)), ExitDisposition::DeferredLeader));
    assert_eq!(group.live_count(), 2);

    assert!(matches!(group.finish_exit(Arc::clone(&workers[0])), ExitDisposition::ReleasedThread));
    assert_eq!(group.live_count(), 1);

    // The last thread out publishes the leader — never leaving it unreapable.
    match group.finish_exit(Arc::clone(&workers[1])) {
        ExitDisposition::WaitableLeader(t) => assert!(Arc::ptr_eq(&t, &leader)),
        _ => panic!("the final thread must publish the deferred leader"),
    }
    assert_eq!(group.live_count(), 0);

    // Retirement is once-only: a repeat can never double-publish the leader.
    assert!(matches!(group.finish_exit(leader), ExitDisposition::AlreadyRetired));
}

#[test]
fn the_latch_survives_the_core_dump_bit() {
    let g = group(1);
    g.group_exit(killed_status(Signum::Sigabrt as u32));
    let st = wait_status(g.group_exit_status().unwrap());
    assert!(wifsignaled(st));
    assert_eq!(wtermsig(st), Signum::Sigabrt as i32);
    assert_ne!(st & 0x80, 0, "WCOREDUMP must survive the group latch");
}

#[test]
fn exec_drain_completes_only_after_a_real_sibling_retirement() {
    use crate::task::{SchedClass, Task};

    let leader = Arc::new(Task::new(201, "exec", SchedClass::Normal { weight: 1024 }));
    let group = Arc::clone(&leader.thread_group);
    let mut sibling = Task::new(202, "sibling", SchedClass::Normal { weight: 1024 });
    sibling.join_thread_group(Arc::clone(&group));
    group.commit_member();
    let sibling = Arc::new(sibling);

    assert!(!group.exec_siblings_gone(), "exec must not replace mm while a sibling lives");
    let _ = group.finish_exit(sibling);
    assert!(group.exec_siblings_gone(), "the real exit retirement releases exec");
}

#[test]
fn clone_thread_publication_is_excluded_by_the_exec_writer() {
    let group = group(1);
    let writer = group.try_exec_update().expect("exec writer");
    assert!(group.try_exec_update_read().is_none(), "clone cannot publish behind exec");
    drop(writer);
    assert!(group.try_exec_update_read().is_some(), "clone proceeds after exec releases");
}

#[test]
fn exec_drain_ready_path_runs_through_the_production_wait_owner() {
    let group = group(1);
    // SAFETY: the ready predicate returns before publishing or scheduling.
    let out = unsafe { group.wait_exec_siblings() };
    assert_eq!(out, crate::task::WaitOutcome::Ready);
}

/// A thread built outside clone(2) (`NtCreateThreadEx`, the thread pool)
/// joins its group unpublished; publication must count it, or its exit
/// retires the last counted member and closes every NT handle of a process
/// whose leader still runs (driver-host devices and pipe servers vanished).
#[test]
fn a_thread_published_outside_clone_is_a_live_member_until_it_exits() {
    use crate::nt_object::NtObject;
    use crate::task::{SchedClass, Task};
    use crate::thread_group::ExitDisposition;

    let leader = Arc::new(Task::new(98_301, "nt-leader", SchedClass::Normal { weight: 1024 }));
    let group = Arc::clone(&leader.thread_group);
    let held = group.nt_handles().insert(NtObject::new_event(98_302, true, false), 0).unwrap();
    let mut worker = Task::new(98_303, "nt-thread", SchedClass::Normal { weight: 1024 });
    worker.join_thread_group(Arc::clone(&group));
    let worker = Arc::new(worker);
    crate::live::publish_new_task(&worker);
    assert_eq!(group.live_count(), 2, "publication counts the joined thread");

    assert!(matches!(group.finish_exit(worker), ExitDisposition::ReleasedThread));
    assert_eq!(group.live_count(), 1, "the leader still runs");
    assert!(group.nt_handles().get(held, 0).is_some(), "a thread exit must not close the process's handles");
}
