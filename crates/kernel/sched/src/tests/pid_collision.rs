// A userspace pid resolves only through the namespace's own numbering. The
// internal tid comes from a separate counter whose range overlaps the visible
// one once enough tasks have been created; a number equal to a live task's
// internal tid must not name that task (KI-2234: `setpgid(child, child)`
// failed EINVAL because the child's pid matched a live thread's internal tid).

use super::common::registry_test_lock;
use crate::task::{SchedClass, Task};
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use namespace_identity::{initial, NamespaceKind};

fn stamped(tid: u32, tgid: u32, vtgid: u32, vtid: u32) -> Arc<Task> {
    let t = Arc::new(Task::new(tid, "pid-collision", SchedClass::Normal { weight: 1024 }));
    t.tgid.store(tgid, Ordering::Release);
    t.security.vtgid.store(vtgid, Ordering::Release);
    t.security.vtid.store(vtid, Ordering::Release);
    t
}

#[test]
fn a_pid_equal_to_another_tasks_internal_tid_names_the_numbered_task() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let root = initial(NamespaceKind::Pid);
    // `thread` is a non-leader whose INTERNAL tid is 24711; `child` is a
    // process the namespace numbered 24711.
    let owner = stamped(24_700, 24_700, 24_650, 24_650);
    let thread = stamped(24_711, 24_700, 24_650, 24_651);
    let child = stamped(31_000, 31_000, 24_711, 24_711);
    for t in [&owner, &thread, &child] { crate::registry::insert(t); }
    let got = crate::registry::lookup_in_namespace(&root, 24_711).expect("pid 24711 is numbered");
    assert!(Arc::ptr_eq(&got, &child), "pid 24711 resolved to internal tid 24711 (tid {})", got.tid);
    assert!(got.pid.is_group_leader(), "setpgid's leader check must see the numbered process");
    // A number nobody holds stays unresolved even though it is a live internal tid.
    assert!(crate::registry::lookup_in_namespace(&root, 24_700).is_none());
    assert!(Arc::ptr_eq(&crate::registry::lookup(24_711).unwrap(), &thread), "kernel handle lookup unchanged");
}

#[test]
fn an_unnumbered_task_draws_a_fresh_pid_instead_of_its_internal_tid() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let root = initial(NamespaceKind::Pid);
    let user = stamped(26_000, 26_000, 25_321, 25_321);
    crate::registry::insert(&user);
    // A kernel thread created after the namespace handed out 25321, whose
    // internal tid happens to be 25321 too.
    let kthread = stamped(25_321, 25_321, 0, 0);
    crate::registry::insert(&kthread);
    let own = kthread.pid.visible_tid(&root).expect("an inserted task is numbered");
    assert_ne!(own, 25_321, "the kernel thread reused a number the namespace already gave away");
    assert_eq!(kthread.security.vtid.load(Ordering::Acquire), own);
    assert_eq!(kthread.security.vtgid.load(Ordering::Acquire), own, "a leader's pid is its tid");
    assert!(Arc::ptr_eq(&crate::registry::lookup_in_namespace(&root, 25_321).unwrap(), &user));
    assert!(Arc::ptr_eq(&crate::registry::lookup_in_namespace(&root, own).unwrap(), &kthread));
}

#[test]
fn a_thread_without_its_own_number_does_not_take_its_process_number() {
    let _g = registry_test_lock();
    crate::registry::clear_for_tests();
    let root = initial(NamespaceKind::Pid);
    let leader = stamped(27_000, 27_000, 25_777, 25_777);
    crate::registry::insert(&leader);
    // A thread built outside clone carries the process number but no thread number.
    let thread = stamped(27_001, 27_000, 25_777, 0);
    crate::registry::insert(&thread);
    let own = thread.pid.visible_tid(&root).expect("an inserted thread is numbered");
    assert_ne!(own, 25_777, "the thread took its process's pid as its own tid");
    assert_eq!(thread.security.vtgid.load(Ordering::Acquire), 25_777, "process number unchanged");
    assert!(Arc::ptr_eq(&crate::registry::lookup_in_namespace(&root, 25_777).unwrap(), &leader));
}
