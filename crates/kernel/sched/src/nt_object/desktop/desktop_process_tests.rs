//! Desktop-process lifecycle (`31fl§6`): one launch per desktop, adoption of
//! the first parentless desktop window, and the close once only the owner remains.
use alloc::sync::Arc;
use crate::{pid::PidIdentity, thread_group::ThreadGroup};
use super::super::{NtObject, NtObjectType, ThreadDesktop};
use super::RootRequest;

fn process(pid: u32) -> Arc<ThreadGroup> { Arc::new(ThreadGroup::new(Arc::new(PidIdentity::new(pid)))) }
fn desktop() -> Arc<NtObject> { NtObject::new_desktop(2, NtObject::new(NtObjectType::WindowStation, 1)).unwrap() }
fn attach(group: &Arc<ThreadGroup>, object: &Arc<NtObject>) {
    let mut thread = ThreadDesktop::new();
    thread.select(&object.desktop().unwrap().station(), object.clone(), false).unwrap();
    group.nt_default_desktop.lock().inherit_default(&thread);
}

/// The first request with no window starts the desktop process; a second
/// requester waits for that one rather than starting another.
#[test]
fn first_request_launches_once_and_later_requests_wait() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let (app, other, shell) = (process(10), process(11), process(12));
    assert!(matches!(payload.request_root(&app), RootRequest::Launch));
    assert!(matches!(payload.request_root(&other), RootRequest::Wait(None)));
    payload.launch_started(&shell);
    assert!(matches!(payload.request_root(&other), RootRequest::Wait(Some(group)) if Arc::ptr_eq(&group, &shell)));
    // The starting process asking before its window exists is not answered
    // with another launch of itself.
    assert!(matches!(payload.request_root(&shell), RootRequest::Starting));
    assert!(payload.adopt_root(0x0010_0001, &shell));
    assert!(matches!(payload.request_root(&app), RootRequest::Root(0x0010_0001)));
    assert!(Arc::ptr_eq(&payload.root_owner().unwrap(), &shell));
}

#[test]
fn an_abandoned_or_vanished_launch_is_retried() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let app = process(10);
    assert!(matches!(payload.request_root(&app), RootRequest::Launch));
    payload.launch_abandoned();
    assert!(matches!(payload.request_root(&app), RootRequest::Launch));
    { let shell = process(12); payload.launch_started(&shell); }
    assert!(matches!(payload.request_root(&app), RootRequest::Launch));
}

/// A desktop that already has its window — the thread-less one forced after
/// a failed launch included — never adopts a later desktop-class window.
#[test]
fn only_the_first_desktop_window_is_adopted() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let shell = process(12);
    assert_eq!(payload.publish_root(5).unwrap(), 5);
    assert!(!payload.adopt_root(0x0010_0001, &shell));
    assert!(payload.root_owner().is_none());
    assert_eq!(payload.root().unwrap().hwnd(), 5);
    assert!(!desktop().desktop().unwrap().adopt_root(0, &shell));
}

/// The owner alone keeps no desktop alive: the last other process leaving
/// arms one close, an attachment cancels it, and a stale generation is inert.
#[test]
fn owner_alone_arms_a_close_that_attachment_cancels() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let (app, shell) = (process(10), process(12));
    attach(&app, &object); attach(&shell, &object);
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
