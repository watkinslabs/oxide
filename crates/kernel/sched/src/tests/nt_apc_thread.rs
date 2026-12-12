//! Completion APC target is the pinned issuing thread, never a tid lookup.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::{Apc, ApcThread};
use crate::task::{SchedClass, Task};

fn published(tid: u32) -> Arc<Task> {
    let task = Arc::new(Task::new(tid, "apc", SchedClass::Normal { weight: 1024 }));
    task.tgid.store(tid, Ordering::Release);
    crate::registry::insert(&task);
    task
}

#[test]
fn queued_apc_leaves_ordinary_waits_asleep_until_their_owner_wakes_them() {
    use crate::{TaskState, WaitState};
    let task = Arc::new(Task::new(42, "apc", SchedClass::Normal { weight: 1024 }));
    let target = ApcThread::new(task.clone());
    let apc = Apc { routine: 1, argument1: 0, argument2: 0, argument3: 0, flags: 0 };
    for state in [WaitState::Uninterruptible, WaitState::Interruptible, WaitState::Killable] {
        task.set_sleep_state(state);
        assert!(target.queue(apc));
        assert_eq!(task.state(), TaskState::Sleeping);
        assert_eq!(task.nt_apc_queue.pop(), Some(apc));
        assert!(task.claim_wake());
        assert!(task.cas_state(TaskState::Waking, TaskState::Runnable).is_ok());
    }
}

#[test]
fn user_apc_can_claim_only_the_current_alertable_sleep() {
    use crate::{TaskState, WaitState};
    for state in [WaitState::Interruptible, WaitState::Killable] {
        let task = Task::new(42, "apc", SchedClass::Normal { weight: 1024 });
        task.set_sleep_state_for(state, true);
        assert_eq!(task.sleep_wait_state(), state);
        assert!(task.claim_wake_for(true));
        assert!(!task.claim_wake());
        assert!(task.cas_state(TaskState::Waking, TaskState::Runnable).is_ok());
        task.set_sleep_state(state);
        assert!(!task.claim_wake_for(true));
        assert!(task.claim_wake());
    }
}

/// The issuer's tid is reused by an unrelated thread before the operation
/// completes: the APC must stay with the issuer, not reach the newcomer.
#[test]
fn completion_apc_stays_with_the_issuer_after_its_tid_is_reused() {
    let _g = crate::tests::common::registry_test_lock();
    crate::registry::clear_for_tests();
    let issuer = published(0x7a10);
    let target = ApcThread::new(Arc::clone(&issuer));
    let newcomer = published(0x7a10);
    assert!(Arc::ptr_eq(&crate::registry::lookup(0x7a10).unwrap(), &newcomer), "tid now names the newcomer");
    let apc = Apc { routine: 0x1000, argument1: 2, argument2: 3, argument3: 0, flags: 0 };
    assert!(target.queue(apc));
    assert_eq!(issuer.nt_apc_queue.pop(), Some(apc));
    assert!(newcomer.nt_apc_queue.is_empty(), "the unrelated thread received the issuer's routine");
}
