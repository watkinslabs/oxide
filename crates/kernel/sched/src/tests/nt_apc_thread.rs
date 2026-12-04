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
