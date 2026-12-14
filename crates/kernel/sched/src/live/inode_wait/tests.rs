use super::*;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use crate::live::runqueue::{self, Runqueue};
use crate::{SchedClass, Task, TaskState, WaitState};

const EMPTY_KEY: usize = usize::MAX;

#[test]
fn wake_prunes_an_empty_keyed_wait_list() {
    let _g = crate::tests::common::hosted_global_test_lock();
    // Other hosted tests use this process-global queue map concurrently;
    // assert the key's lifecycle rather than a racy whole-map count.
    let key = EMPTY_KEY - 0x1000;
    assert!(!WAITERS.has_queue((key, false)));
    WAITERS.prepare((key, false));
    wake(key);
    assert!(!WAITERS.has_queue((key, false)));
}

#[test]
fn file_lock_park_publishes_interruptible_and_admits_a_fake_freezer_wake() {
    let _g = crate::tests::common::hosted_global_test_lock();
    const KEY: usize = usize::MAX - 1;
    let task = Arc::new(Task::new(0x72f1, "file-lock-wait",
        SchedClass::Normal { weight: 1024 }));
    task.kernel_thread.store(false, Ordering::Release);
    let idle = Arc::new(Task::new(0xffff_72f1, "idle", SchedClass::Idle));
    // SAFETY: hosted test owns CPU0's transient runqueue for this focused
    // publication control and uninstalls it before returning.
    unsafe { runqueue::install_global(Runqueue::new(0, idle)); }
    let rq = runqueue::global().expect("just installed");
    // SAFETY: hosted model owns this runqueue; no context switch races it.
    let _ = unsafe { rq.swap_current(Arc::clone(&task)) };

    park_interruptible(KEY);
    assert_eq!(task.state(), TaskState::Sleeping);
    assert_eq!(task.sleep_wait_state(), WaitState::Interruptible);
    task.freeze_reasons.store(crate::freeze_reason::SLEEP, Ordering::Release);
    assert_eq!(task.deliverable_signals(), 0);
    assert!(crate::signal_pending_state(&task, task.sleep_wait_state()),
        "the published wait state must admit the freezer's fake signal wake");

    task.set_state(TaskState::Runnable);
    wake(KEY);
    // SAFETY: paired with this test's isolated install above.
    unsafe { runqueue::uninstall_global(); }
}

fn user_task(tid: u32) -> Arc<Task> {
    let task = Arc::new(Task::new(tid, "rwsem-wait", SchedClass::Normal { weight: 1024 }));
    task.kernel_thread.store(false, Ordering::Release);
    task
}

#[test]
fn debugger_freeze_cannot_consume_a_kernel_rwsem_handoff() {
    let _g = crate::tests::common::hosted_global_test_lock();
    for writer in [false, true] {
        const KEY: usize = usize::MAX - 0x4f;
        let task = user_task(0x72f7);
        let idle = Arc::new(Task::new(0xffff_72f7, "idle", SchedClass::Idle));
        // SAFETY: this hosted test owns CPU0 until uninstall.
        unsafe { runqueue::install_global(Runqueue::new(0, idle)); }
        let rq = runqueue::global().unwrap();
        // SAFETY: no other switch on this isolated runqueue.
        let _ = unsafe { rq.swap_current(task.clone()) };
        park_rwsem(KEY, writer, 0);
        let waker = user_task(0x72f8);
        // SAFETY: the lock owner runs after the waiter has parked.
        let _ = unsafe { rq.swap_current(waker) };
        task.thread_group.nt_process_suspend.store(1, Ordering::Release);
        assert!(task.nt_suspend_requested());
        wake_rwsem(KEY, writer);
        let after = task.state();
        let pending = task.nt_wake_pending.load(Ordering::Acquire);
        let suspended = task.nt_suspend_requested();
        task.thread_group.nt_process_suspend.store(0, Ordering::Release);
        task.set_state(TaskState::Runnable);
        wake(KEY);
        // SAFETY: paired with the isolated install above.
        unsafe { runqueue::uninstall_global(); }
        assert_eq!(after, TaskState::Runnable, "writer={writer}");
        assert!(!pending, "resume must not replay the lock wake");
        assert!(suspended, "the return to user mode still owes a checkpoint");
    }
}

/// A writer roused by an unrelated wake (an NT APC, a signalfd notify) runs
/// on, takes the lock and later sleeps elsewhere. Its rwsem registration must
/// not outlive that wait: the lock's next writer handoff would otherwise pick
/// the stale entry, wake the task out of its unrelated sleep and leave the
/// real writer parked for good, with every later reader queued behind it.
#[test]
fn a_spuriously_woken_rwsem_writer_does_not_absorb_the_next_handoff() {
    let _g = crate::tests::common::hosted_global_test_lock();
    // Real keys are lock addresses: aligned, so the writer tag bit is free.
    const KEY: usize = usize::MAX - 0x2f;
    const ELSEWHERE: usize = usize::MAX - 0x3f;
    let stale = user_task(0x72f2);
    let writer = user_task(0x72f3);
    let idle = Arc::new(Task::new(0xffff_72f2, "idle", SchedClass::Idle));
    // SAFETY: hosted test owns CPU0's transient runqueue for this focused
    // wait-list control and uninstalls it before returning.
    unsafe { runqueue::install_global(Runqueue::new(0, idle)); }
    let rq = runqueue::global().expect("just installed");
    // SAFETY: hosted model owns this runqueue; no context switch races it.
    let _ = unsafe { rq.swap_current(Arc::clone(&stale)) };
    park_rwsem(KEY, true, 0);
    assert_eq!(stale.state(), TaskState::Sleeping);
    // Unrelated wake: the task runs again without the rwsem popping it.
    stale.set_state(TaskState::Runnable);
    finish_rwsem_wait();
    // It now sleeps on something else entirely.
    park(ELSEWHERE);
    assert_eq!(stale.state(), TaskState::Sleeping);

    // SAFETY: as above; the hosted runqueue has no concurrent switch.
    let _ = unsafe { rq.swap_current(Arc::clone(&writer)) };
    park_rwsem(KEY, true, 0);
    // The releasing reader runs on another task.
    let waker = user_task(0x72f4);
    // SAFETY: as above.
    let _ = unsafe { rq.swap_current(waker) };
    wake_rwsem(KEY, true);
    let (woken, untouched) = (writer.state(), stale.state());

    stale.set_state(TaskState::Runnable);
    writer.set_state(TaskState::Runnable);
    wake(ELSEWHERE);
    wake(KEY);
    // SAFETY: paired with this test's isolated install above.
    unsafe { runqueue::uninstall_global(); }
    assert_ne!(woken, TaskState::Sleeping, "the queued writer never received the handoff");
    assert_eq!(untouched, TaskState::Sleeping, "the handoff woke a task sleeping on another wait");
}
