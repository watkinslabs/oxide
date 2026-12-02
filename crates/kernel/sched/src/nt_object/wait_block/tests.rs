// A multi-object wait's list is woken by the signal of every object it
// names, whichever process signals; registrations end with the wait.

use alloc::sync::Arc;
use super::*;
use crate::live::WaitList;
use crate::nt_object::{NtHandleTable, NtObjectType};

#[test]
fn every_dispatcher_signal_wakes_the_registered_list() {
    let table = NtHandleTable::new();
    let list = Arc::new(WaitList::new());
    let event = table.new_event(true, false);
    let semaphore = table.new_semaphore(0, 4);
    let mutant = table.new_mutant(Some(7));
    let job = table.new_job();
    let blocks: alloc::vec::Vec<_> = [&event, &semaphore, &mutant, &job].into_iter()
        .map(|object| watch_object(object, &list).unwrap()).collect();
    event.event().unwrap().set();
    assert_eq!(event.wait_blocks().unwrap().woken(), 1);
    event.event().unwrap().pulse();
    assert_eq!(event.wait_blocks().unwrap().woken(), 2);
    semaphore.semaphore().unwrap().release(1).unwrap();
    assert_eq!(semaphore.wait_blocks().unwrap().woken(), 1);
    mutant.mutant().unwrap().release(7).unwrap();
    assert_eq!(mutant.wait_blocks().unwrap().woken(), 1);
    job.job().unwrap().terminate(0);
    assert_eq!(job.wait_blocks().unwrap().woken(), 1, "a job signals through its own event");
    drop(blocks);
    for object in [&event, &semaphore, &mutant, &job] { assert_eq!(object.wait_blocks().unwrap().len(), 0); }
}

#[test]
fn a_signal_after_the_wait_ends_wakes_nothing() {
    let table = NtHandleTable::new();
    let list = Arc::new(WaitList::new());
    let event = table.new_event(false, false);
    drop(watch_object(&event, &list).unwrap());
    event.event().unwrap().set();
    assert_eq!(event.wait_blocks().unwrap().woken(), 0);
}

#[test]
fn objects_without_a_signal_take_no_block() {
    let table = NtHandleTable::new();
    let list = Arc::new(WaitList::new());
    let key = table.new_object(NtObjectType::Key);
    assert!(watch_object(&key, &list).is_none());
}

/// An input-idle wait names the target process with the idle latch: the
/// process's end wakes the waiter's list, so a dying process ends the wait
/// at once rather than at its timeout.
#[test]
fn a_process_end_wakes_the_list_watching_it() {
    let task = Arc::new(crate::Task::new(61, "nt-desktop", crate::SchedClass::Normal { weight: 1024 }));
    task.thread_group.leader_pid().attach(&task);
    let list = Arc::new(WaitList::new());
    let block = watch_process(&task.thread_group, &list).unwrap();
    assert_eq!(task.thread_group.nt_process_done.blocks().len(), 1);
    assert!(!block.object().is_signaled());
    let _ = Arc::clone(&task.thread_group).finish_exit(Arc::clone(&task));
    assert_eq!(block.object().wait_blocks().unwrap().woken(), 1);
    assert!(block.object().is_signaled());
    drop(block);
    assert_eq!(task.thread_group.nt_process_done.blocks().len(), 0);
}

#[test]
fn a_released_process_takes_no_block() {
    let task = Arc::new(crate::Task::new(62, "nt-desktop", crate::SchedClass::Normal { weight: 1024 }));
    assert!(watch_process(&task.thread_group, &Arc::new(WaitList::new())).is_none(), "no leader task: the process has ended");
}
