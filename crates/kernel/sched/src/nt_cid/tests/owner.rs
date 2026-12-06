//! Owner contract (`31f§4`): one space for processes and threads, typed
//! lookup, lifetime of the referenced object, reservation binding.

use alloc::sync::Arc;
use crate::{nt_cid, Task};

extern crate alloc;

fn task(tid: u32) -> Arc<Task> { Arc::new(Task::new(tid, "nt-cid-test", crate::SchedClass::Normal { weight: 1024 })) }

#[test]
fn the_main_thread_id_differs_from_its_process_id() {
    let leader = task(0x0c1d_0001);
    let pid = nt_cid::process_id(&leader.thread_group);
    let tid = nt_cid::assign_thread(&leader);
    assert_ne!(pid, 0);
    assert_ne!(tid, 0);
    assert_ne!(pid, tid, "one id space: a process and its main thread never share an id");
    assert_eq!(pid & 3, 0);
    assert_eq!(tid & 3, 0);
    assert!(pid >= nt_cid::FIRST_INDEX * nt_cid::CID_GRANULE);
    assert_eq!(nt_cid::assign_thread(&leader), tid, "stable");
    assert_eq!(nt_cid::process_id(&leader.thread_group), pid, "stable");
    assert_ne!(u32::try_from(leader.tid).unwrap(), tid, "not the Linux tid");
}

#[test]
fn lookups_are_typed() {
    let leader = task(0x0c1d_0002);
    let pid = nt_cid::process_id(&leader.thread_group);
    let tid = nt_cid::assign_thread(&leader);
    assert!(Arc::ptr_eq(&nt_cid::lookup_thread(tid).unwrap(), &leader));
    assert!(Arc::ptr_eq(&nt_cid::lookup_process(pid).unwrap(), &leader.thread_group));
    assert!(nt_cid::lookup_process(tid).is_none(), "a thread id names no process");
    assert!(nt_cid::lookup_thread(pid).is_none(), "a process id names no thread");
    assert!(Arc::ptr_eq(&nt_cid::lookup_thread(tid | 3).unwrap(), &leader), "low bits ignored");
}

#[test]
fn an_id_resolves_while_referenced_and_dies_with_the_object() {
    let thread = task(0x0c1d_0003);
    let tid = nt_cid::assign_thread(&thread);
    let held = Arc::clone(&thread);
    drop(thread);
    assert!(nt_cid::lookup_thread(tid).is_some(), "a reference (handle, IRP) keeps the id");
    let group = Arc::clone(&held.thread_group);
    let pid = nt_cid::process_id(&group);
    drop(held);
    assert!(nt_cid::lookup_thread(tid).is_none(), "final release frees the thread id");
    assert!(!nt_cid::allocated(tid), "the slot is released, not leaked");
    assert!(nt_cid::lookup_process(pid).is_some(), "the process outlives its thread while referenced");
    drop(group);
    assert!(nt_cid::lookup_process(pid).is_none(), "final release frees the process id");
    assert!(!nt_cid::allocated(pid));
}

#[test]
fn a_reservation_binds_to_the_object_built_after_it() {
    let pid = nt_cid::reserve().unwrap();
    let tid = nt_cid::reserve().unwrap();
    let (p, t) = (pid.id(), tid.id());
    assert_ne!(p, t);
    assert!(nt_cid::lookup_thread(t).is_none(), "reserved, not yet bound");
    let child = task(0x0c1d_0004);
    assert!(pid.bind_process(&child.thread_group));
    assert!(tid.bind_thread(&child));
    assert_eq!(nt_cid::thread_id(&child), t, "the TEB's id is the task's id");
    assert_eq!(nt_cid::process_id(&child.thread_group), p);
    assert!(Arc::ptr_eq(&nt_cid::lookup_thread(t).unwrap(), &child));
    let late = nt_cid::reserve().unwrap();
    let late_id = late.id();
    assert!(!late.bind_thread(&child), "a task keeps its first id");
    assert!(!nt_cid::allocated(late_id), "a refused reservation is freed");
    let unused = nt_cid::reserve().unwrap();
    let unused_id = unused.id();
    drop(unused);
    assert!(!nt_cid::allocated(unused_id), "an unbound reservation is freed");
}

#[test]
fn a_published_task_gets_its_id_through_the_registry() {
    let _guard = crate::tests::common::registry_test_lock();
    let thread = task(0x0c1d_0005);
    assert_eq!(nt_cid::thread_id(&thread), 0, "unpublished and unbound: no id");
    crate::registry::insert(&thread);
    let tid = nt_cid::thread_id(&thread);
    assert_ne!(tid, 0);
    assert!(Arc::ptr_eq(&nt_cid::lookup_thread(tid).unwrap(), &thread));
}
