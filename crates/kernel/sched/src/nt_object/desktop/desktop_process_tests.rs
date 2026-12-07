//! Desktop-process lifecycle (`31fl§6`): adoption of the desktop's own
//! window, and the close once only the owner remains.
use alloc::sync::Arc;
use crate::{pid::PidIdentity, thread_group::ThreadGroup};
use super::super::{NtObject, NtObjectType, ThreadDesktop};

fn process(pid: u32) -> Arc<ThreadGroup> { Arc::new(ThreadGroup::new(Arc::new(PidIdentity::new(pid)))) }
fn desktop() -> Arc<NtObject> { NtObject::new_desktop(2, NtObject::new(NtObjectType::WindowStation, 1)).unwrap() }
fn attach(group: &Arc<ThreadGroup>, object: &Arc<NtObject>) {
    let mut thread = ThreadDesktop::new();
    thread.select(&object.desktop().unwrap().station(), object.clone(), false).unwrap();
    group.nt_default_desktop.lock().inherit_default(&thread);
}

/// Only the desktop's own window is adopted, by one live process at a time;
/// a process that exits leaves it to the next adopter.
#[test]
fn only_the_desktop_window_is_adopted_by_one_live_process() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let shell = process(12);
    assert!(!payload.adopt_root(5, &shell), "no desktop window yet");
    assert_eq!(payload.publish_root(5).unwrap(), 5);
    assert!(!payload.adopt_root(0x0010_0001, &shell), "not the desktop window");
    assert!(payload.root_owner().is_none());
    assert!(payload.adopt_root(5, &shell));
    assert!(Arc::ptr_eq(&payload.root_owner().unwrap(), &shell));
    assert!(!payload.adopt_root(5, &process(13)), "already owned");
    drop(shell);
    let next = process(14);
    assert!(payload.adopt_root(5, &next), "an exited owner leaves the window thread-less");
    assert_eq!(payload.root().unwrap().hwnd(), 5);
}

/// The owner alone keeps no desktop alive: the last other process leaving
/// arms one close, an attachment cancels it, and a stale generation is inert.
#[test]
fn owner_alone_arms_a_close_that_attachment_cancels() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let (app, shell) = (process(10), process(12));
    attach(&app, &object); attach(&shell, &object);
    payload.publish_root(0x0010_0001).unwrap();
    assert!(payload.adopt_root(0x0010_0001, &shell));
    assert_eq!(super::close_after_detach(&payload, &object, &app), None, "two still attached");
    let _ = app.nt_default_desktop.lock().detach();
    let first = super::close_after_detach(&payload, &object, &app).unwrap();
    assert_eq!(super::close_after_detach(&payload, &object, &app), None, "already armed");
    let late = process(13); attach(&late, &object);
    assert!(!payload.close_due(first), "an attachment cancels the close");
    let _ = late.nt_default_desktop.lock().detach();
    let second = super::close_after_detach(&payload, &object, &late).unwrap();
    assert_ne!(first, second);
    assert!(!payload.close_due(first));
    assert!(payload.close_due(second));
    assert!(!payload.close_due(second), "consumed once");
    // The owner's own departure closes nothing.
    let _ = shell.nt_default_desktop.lock().detach();
    assert_eq!(super::close_after_detach(&payload, &object, &shell), None);
}

/// Without a desktop process (the thread-less window) nothing arms a close:
/// the desktop ends with its last attached process as before.
#[test]
fn a_thread_less_desktop_never_arms_a_close() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let (app, other) = (process(10), process(11));
    attach(&app, &object); attach(&other, &object);
    payload.publish_root(5).unwrap();
    let _ = app.nt_default_desktop.lock().detach();
    assert_eq!(super::close_after_detach(&payload, &object, &app), None);
}

/// The first request finding the thread-less root with no desktop process
/// starts one; a second requester waits for it; the starter itself is
/// answered at once; once settled no request launches again.
#[test]
fn a_threadless_root_launches_the_desktop_process_once() {
    use super::RootRequest;
    let object = desktop(); let payload = object.desktop().unwrap();
    payload.publish_root(5).unwrap();
    let (app, other, shell) = (process(10), process(11), process(12));
    assert!(matches!(payload.request_root(&app), RootRequest::Launch));
    assert!(matches!(payload.request_root(&other), RootRequest::Wait(None)));
    payload.launch_started(&shell);
    assert!(matches!(payload.request_root(&other), RootRequest::Wait(Some(group)) if Arc::ptr_eq(&group, &shell)));
    assert!(matches!(payload.request_root(&shell), RootRequest::Ready));
    assert!(payload.adopt_root(5, &shell));
    assert!(matches!(payload.request_root(&other), RootRequest::Ready));
    payload.launch_settled();
    drop(shell);
    assert!(matches!(payload.request_root(&app), RootRequest::Ready), "settled: no relaunch");
}

#[test]
fn an_abandoned_or_vanished_launch_is_retried_until_settled() {
    use super::RootRequest;
    let object = desktop(); let payload = object.desktop().unwrap();
    payload.publish_root(5).unwrap();
    let app = process(10);
    assert!(matches!(payload.request_root(&app), RootRequest::Launch));
    payload.launch_abandoned();
    assert!(matches!(payload.request_root(&app), RootRequest::Launch));
    { let shell = process(12); payload.launch_started(&shell); }
    assert!(matches!(payload.request_root(&app), RootRequest::Launch));
    payload.launch_settled();
    assert!(matches!(payload.request_root(&app), RootRequest::Ready));
}
