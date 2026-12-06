// Process pidfd readiness vs zombie waitability. A parent that watches its
// child's pidfd with EPOLLONESHOT (an event-loop child watch) wakes on the
// readiness edge and immediately runs `waitid(P_PIDFD, WEXITED|WNOHANG)`. The
// edge is consumed by that wake, so the zombie must already be waitable when
// readiness is published, or the parent never reaps the child.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU8, Ordering};

use super::common::registry_test_lock;
use crate::signum::Signum;
use crate::task::{SchedClass, Task};
use crate::thread_group::ExitDisposition;

const PARENT: u32 = 7600;
const CHILD: u32 = 7601;
const SUB_ID: u32 = 1;
const UNSEEN: u8 = 0;
const READY_NOT_WAITABLE: u8 = 1;
const READY_AND_WAITABLE: u8 = 2;

/// The parent's child watch: on the readiness wake, the `WNOHANG` peek it runs.
struct ParentWatch { parent: u32, seen: AtomicU8 }

impl vfs::EpollNotify for ParentWatch {
    fn notify(&self) {
        let waitable = crate::live::peek_one(self.parent, self.parent, CHILD as i32, 0, 0).is_some();
        self.seen.store(if waitable { READY_AND_WAITABLE } else { READY_NOT_WAITABLE },
            Ordering::Release);
    }
}

fn published(tid: u32) -> Arc<Task> {
    let t = Arc::new(Task::new_user(tid, "pidfd-wait", SchedClass::Normal { weight: 1024 },
        vmm::AddressSpace::new(0).unwrap()));
    t.exit_signal.store(Signum::Sigchld.as_u8(), Ordering::Release);
    t.security.vtgid.store(tid, Ordering::Release);
    crate::registry::insert(&t);
    t
}

#[test]
fn process_pidfd_turns_ready_only_once_the_zombie_is_waitable() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let p = published(PARENT);
    let c = published(CHILD);
    c.parent_tid.store(p.tid, Ordering::Release);
    c.set_parent_weak(Some(Arc::downgrade(&p)));
    c.set_pgrp(p.pgrp());
    let watch = Arc::new(ParentWatch { parent: p.tid, seen: AtomicU8::new(UNSEEN) });
    let weak: Weak<dyn vfs::EpollNotify> = Arc::downgrade(&(watch.clone() as Arc<dyn vfs::EpollNotify>));
    c.pid.poll_subscribers().subscribe(SUB_ID, weak);

    // The exit path's two halves, in order: group retirement, then parent
    // publication.
    let leader = match c.thread_group.finish_exit(Arc::clone(&c)) {
        ExitDisposition::WaitableLeader(leader) => leader,
        _ => panic!("a single-thread exit releases its leader"),
    };
    assert!(!c.pid.exit_ready(), "pidfd ready before the zombie was published");
    crate::live::enqueue_zombie(leader);

    assert!(c.pid.exit_ready(), "published zombie leaves its pidfd unready");
    assert_eq!(watch.seen.load(Ordering::Acquire), READY_AND_WAITABLE,
        "the readiness wake found no waitable zombie (1 = woke too early, 0 = never woke)");
    assert!(crate::live::reap_one(p.tid, p.tid, CHILD as i32, 0, 0).is_some());
    crate::registry::clear_for_tests();
}
