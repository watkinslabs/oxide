use alloc::sync::Arc;
use super::*;

fn task(tid: u32) -> Arc<Task> { Arc::new(Task::new(tid, "debuggee", crate::SchedClass::Normal { weight: 1024 })) }

fn take(object: &NtDebugObject) -> Arc<NtDebugEvent> {
    let mut effects = Effects::default();
    let event = match object.wait(&mut effects) { WaitResult::Event(taken) => taken.event, _ => panic!("no event") };
    effects.signal();
    event
}

/// Queuing suspends the process and raises the object; a debugger takes
/// events in order, one outstanding per process, and continuing one resumes
/// the process and lets the next be taken.
#[test]
fn events_are_taken_one_per_process_and_continuing_resumes() {
    let object = NtDebugObject::new(0);
    let (a, b) = (task(0x7d01), task(0x7d02));
    attach(&a.thread_group, &object).unwrap();
    let mut effects = Effects::default();
    assert!(generate(&b, DebugData::ExitThread { code: 0 }, &mut effects).is_none(), "an undebugged process queues nothing");
    let first = generate(&a, DebugData::CreateThread { start: 0x1000 }, &mut effects).unwrap();
    let _second = generate(&a, DebugData::ExitThread { code: 7 }, &mut effects).unwrap();
    assert_eq!(effects.suspend.len(), 2, "each event suspends its process once");
    effects.signal();
    assert!(object.sync().is_signaled());
    let taken = take(&object);
    assert!(Arc::ptr_eq(&taken, &first));
    let mut effects = Effects::default();
    assert!(matches!(object.wait(&mut effects), WaitResult::ReplyPending), "the process has one outstanding");
    effects.signal();
    assert!(!object.sync().is_signaled());
    let mut effects = Effects::default();
    assert_eq!(object.continue_event(&a.thread_group, &b, DBG_CONTINUE, &mut effects), Err(DebugError::AccessDenied));
    assert_eq!(object.continue_event(&a.thread_group, &a, 5, &mut effects), Err(DebugError::InvalidParameter));
    object.continue_event(&a.thread_group, &a, DBG_CONTINUE, &mut effects).unwrap();
    assert_eq!(effects.resume.len(), 1);
    effects.signal();
    assert_eq!(first.continued(), Some(DBG_CONTINUE));
    assert!(first.sync().is_signaled() && object.sync().is_signaled());
    assert!(matches!(take(&object).data(), DebugData::ExitThread { code: 7 }));
}

/// A reply-later puts the taken event back; detaching continues every event
/// of the process; an empty object is idle.
#[test]
fn reply_later_requeues_and_detach_continues_everything() {
    let object = NtDebugObject::new(0);
    let a = task(0x7d03);
    assert!(matches!(object.wait(&mut Effects::default()), WaitResult::Idle));
    attach(&a.thread_group, &object).unwrap();
    assert_eq!(attach(&a.thread_group, &object), Err(DebugError::AccessDenied), "debugged already");
    let event = generate(&a, DebugData::UnloadDll { base: 0x5000 }, &mut Effects::default()).unwrap();
    take(&object);
    let mut effects = Effects::default();
    object.continue_event(&a.thread_group, &a, DBG_REPLY_LATER, &mut effects).unwrap();
    assert!(effects.resume.is_empty(), "the process stays suspended");
    assert!(Arc::ptr_eq(&take(&object), &event));
    let mut effects = Effects::default();
    detach(&a.thread_group, &object, &mut effects).unwrap();
    assert_eq!(event.continued(), Some(DBG_CONTINUE));
    assert_eq!(effects.resume.len(), 1);
    assert!(debug_object(&a.thread_group).is_none());
    assert!(matches!(object.wait(&mut Effects::default()), WaitResult::Idle));
}

/// A new process takes an explicit object (children too unless refused),
/// else its creator's when the creator debugs its children.
#[test]
fn new_processes_inherit_their_creators_debugger() {
    let object = NtDebugObject::new(0);
    let (creator, child, grandchild) = (task(0x7d04), task(0x7d05), task(0x7d06));
    place_new_process(&child.thread_group, &creator.thread_group, Some(Arc::clone(&object)), false);
    assert!(debug_object(&child.thread_group).is_some_and(|ours| Arc::ptr_eq(&ours, &object)) && debugs_children(&child.thread_group));
    place_new_process(&grandchild.thread_group, &child.thread_group, None, false);
    assert!(debug_object(&grandchild.thread_group).is_some());
    assert!(debugs_children(&creator.thread_group), "a process debugs its children by default");
    let (other, orphan) = (task(0x7d07), task(0x7d08));
    place_new_process(&other.thread_group, &creator.thread_group, Some(Arc::clone(&object)), true);
    assert!(!debugs_children(&other.thread_group));
    place_new_process(&orphan.thread_group, &other.thread_group, None, false);
    assert!(debug_object(&orphan.thread_group).is_none());
}

/// `DBG_REPLY_LATER` for a thread its own suspension holds keeps the event
/// back (the process resumed once for it) until that thread is resumed,
/// which queues it again and suspends the process; a thread only its
/// process suspends replays the event at once.
#[test]
fn reply_later_holds_a_suspended_threads_event_until_its_resume() {
    let object = NtDebugObject::new(0);
    let a = task(0x7d09);
    attach(&a.thread_group, &object).unwrap();
    let event = generate(&a, DebugData::CreateThread { start: 0x2000 }, &mut Effects::default()).unwrap();
    take(&object);
    assert_eq!(a.nt_suspend(), Ok(0));
    let mut effects = Effects::default();
    object.continue_event(&a.thread_group, &a, DBG_REPLY_LATER, &mut effects).unwrap();
    assert_eq!(effects.resume.len(), 1, "the process is resumed for the held event");
    effects.signal();
    assert!(!event.sync().is_signaled());
    assert!(matches!(object.wait(&mut Effects::default()), WaitResult::ReplyPending), "a held event is not handed out");
    assert_eq!(a.nt_resume(), 1);
    resume_delayed_debug_events(&a);
    assert!(object.sync().is_signaled(), "the resumed thread's event is takeable again");
    assert!(Arc::ptr_eq(&take(&object), &event));
}

/// A thread is suspended by its own depth or its process's; a system
/// thread only by its own.
#[test]
fn a_thread_is_suspended_by_its_own_or_its_processs_depth() {
    let a = task(0x7d0a);
    assert!(!a.nt_suspend_requested());
    a.thread_group.nt_process_suspend.store(1, core::sync::atomic::Ordering::Release);
    assert!(a.nt_suspend_requested());
    assert_eq!(a.nt_own_suspend_count(), 0, "the process depth is not the thread's own");
    a.thread_group.nt_process_suspend.store(0, core::sync::atomic::Ordering::Release);
    assert_eq!(a.nt_suspend(), Ok(0));
    assert!(a.nt_suspend_requested());
}
