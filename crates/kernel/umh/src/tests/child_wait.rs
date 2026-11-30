use alloc::sync::Arc;
use sched::{SchedClass, Signum, Task};
use sched::exit::notify::{exit_notify, ParentSigchld};

fn autoreap(parent: &Task) -> bool {
    let action = parent.sigactions_ref().get(Signum::Sigchld as u32);
    exit_notify(true, true, Some(Signum::Sigchld as u32),
        ParentSigchld { handler: action.handler, flags: action.flags }).autoreap
}

#[test]
fn child_wait_keeps_status_until_collection_then_restores_worker_idle() {
    let parent = Arc::new(Task::new(893, "helper", SchedClass::Normal { weight: 1024 }));
    sched::registry::clear_for_tests();
    sched::registry::insert(&parent);
    assert!(autoreap(&parent), "unclaimed children of a worker auto-reap");
    let guard = super::ChildWaitSignal::new(Arc::clone(&parent)).unwrap();
    assert!(!autoreap(&parent), "a waited child must retain its exit status");
    parent.thread_group.publish_shared(Signum::Sigchld as u32);
    assert_ne!(parent.thread_group.shared_pending() & Signum::Sigchld.bit(), 0);
    drop(guard);
    assert!(autoreap(&parent));
    assert_eq!(parent.thread_group.shared_pending() & Signum::Sigchld.bit(), 0);
    sched::registry::clear_for_tests();
}
