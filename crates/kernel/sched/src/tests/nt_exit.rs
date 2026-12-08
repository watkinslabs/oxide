use super::*;
use alloc::sync::Arc;

fn task(tid: u32) -> Arc<Task> { Arc::new(Task::new(tid, "nt-exit", crate::SchedClass::Normal { weight: 1024 })) }

/// A linux exit keeps the low byte of the code; the thread object keeps all 32 bits.
fn linux_byte(code: u32) -> u32 { crate::exit::status::exit_code(crate::exit::status::from_exit_code(u64::from(code))) as u32 }

#[test]
fn a_terminated_thread_reports_its_full_code_only_once_it_has_ended() {
    let t = task(801);
    terminate_thread(&t, 0x1234);
    assert_eq!(t.nt_termination.reported_exit_code(), None, "a running thread is still active");
    thread_exiting(&t, linux_byte(0x1234));
    assert!(t.nt_termination.complete());
    assert_eq!(t.nt_termination.reported_exit_code(), Some(0x1234));
    assert_eq!(t.thread_group.nt_exit_code.get(), Some(0x1234), "the final thread's code is the process code");
}

#[test]
fn a_thread_no_termination_named_keeps_its_linux_exit_code() {
    let t = task(802);
    thread_exiting(&t, 7);
    t.nt_termination.complete();
    assert_eq!(t.nt_termination.reported_exit_code(), Some(7));
}

#[test]
fn process_termination_names_every_thread_and_the_process() {
    let t = task(803);
    assert_eq!(t.thread_group.nt_exit_code.get(), None, "an active process has no code");
    terminate_process(&t, 0xc000_0005);
    thread_exiting(&t, linux_byte(0xc000_0005));
    t.nt_termination.complete();
    assert_eq!(t.nt_termination.reported_exit_code(), Some(0xc000_0005));
    assert_eq!(t.thread_group.nt_exit_code.get(), Some(0xc000_0005));
}

#[test]
fn a_later_nonzero_termination_replaces_the_code_and_the_final_thread_does_not() {
    let code = ProcessExitCode::new();
    code.terminate(5);
    code.terminate(0);
    assert_eq!(code.get(), Some(5), "a zero termination keeps an earlier code");
    code.terminate(9);
    code.latch_final(1);
    assert_eq!(code.get(), Some(9));
    let fresh = ProcessExitCode::new();
    fresh.terminate(0);
    assert_eq!(fresh.get(), Some(0));
    let thread = ThreadExitCode::new();
    thread.settle(3);
    thread.set(u32::MAX);
    thread.settle(4);
    assert_eq!(thread.get(), Some(u32::MAX), "every 32-bit code is a code");
}

/// A process object signals when its last thread retires, not its leader:
/// an early leader exit leaves the process active, waits unsatisfied and its
/// code STILL_ACTIVE; the final worker's retirement signals it with that
/// worker's code.
#[test]
fn a_process_object_signals_when_its_last_thread_ends_not_its_leader() {
    use crate::nt_object::{watch_object, NtObject};
    let leader = task(810);
    let group = Arc::clone(&leader.thread_group);
    let mut worker = Task::new(811, "nt-worker", crate::SchedClass::Normal { weight: 1024 });
    worker.join_thread_group(Arc::clone(&group));
    group.commit_member();
    let worker = Arc::new(worker);
    let process = NtObject::new_process(810, Arc::clone(&leader));
    let list = Arc::new(crate::live::WaitList::new());
    let _block = watch_object(&process, &list).unwrap();

    thread_exiting(&leader, 3);
    let _ = Arc::clone(&group).finish_exit(Arc::clone(&leader));
    leader.nt_termination.complete();
    assert!(!process.is_signaled_at(1, 1) && !crate::nt_object::Select::new(alloc::vec![process.clone()], crate::nt_object::SelectOp::Any, 1).try_satisfy(1).is_some(), "leader exit leaves the process active");
    assert!(!process.termination().unwrap().is_complete());
    assert_eq!(process.wait_blocks().unwrap().woken(), 0);
    assert_eq!(group.nt_exit_code.get(), None, "the exit code reads STILL_ACTIVE");

    thread_exiting(&worker, 9);
    let _ = Arc::clone(&group).finish_exit(Arc::clone(&worker));
    assert!(process.is_signaled_at(1, 1) && crate::nt_object::Select::new(alloc::vec![process.clone()], crate::nt_object::SelectOp::Any, 1).try_satisfy(1).is_some());
    assert!(process.termination().unwrap().is_complete());
    assert_eq!(process.wait_blocks().unwrap().woken(), 1);
    assert_eq!(group.nt_exit_code.get(), Some(9), "the last thread's code is the process code");
}

/// Terminating another process kills every thread at once. A kill that only
/// woke one thread left the rest alive: the woken thread's own fatal path
/// found the group exit already latched by the termination and zapped nobody.
#[cfg(feature = "hosted")]
#[test]
fn terminating_another_process_posts_the_kill_to_every_thread() {
    let _g = crate::tests::common::registry_test_lock();
    crate::registry::clear_for_tests();
    let leader = task(0x7b00);
    leader.tgid.store(0x7b00, Ordering::Release);
    let members: alloc::vec::Vec<Arc<Task>> = (1..4).map(|n| { let t = task(0x7b00 + n); t.tgid.store(0x7b00, Ordering::Release); t }).collect();
    // A thread of another process is not touched.
    let other = task(0x7c00);
    other.tgid.store(0x7c00, Ordering::Release);
    // Queued tasks: the wake has nothing to place on this host.
    for t in core::iter::once(&leader).chain(&members).chain([&other]) { t.on_rq.store(true, Ordering::Release); crate::registry::insert(t); }
    kill_process(&leader.thread_group, 0xc000_013a);
    let kill = crate::signum::Signum::Sigkill.bit();
    for t in core::iter::once(&leader).chain(&members) {
        assert_ne!(t.sigpending.load(Ordering::Acquire) & kill, 0, "thread {:#x} was not killed", t.tid);
    }
    assert_eq!(other.sigpending.load(Ordering::Acquire) & kill, 0);
    assert_eq!(leader.thread_group.nt_exit_code.get(), Some(0xc000_013a));
    crate::registry::clear_for_tests();
}
