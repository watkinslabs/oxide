//! System processes (`31fl§6`): marking releases the desktop user once, a
//! system process keeps no desktop alive, and the machine's shutdown event
//! is never signalled by a process end.
use alloc::sync::Arc;
use crate::{pid::PidIdentity, thread_group::ThreadGroup};
use super::super::{NtObject, NtObjectType, ThreadDesktop};
use super::Marking;

fn process(pid: u32) -> Arc<ThreadGroup> { Arc::new(ThreadGroup::new(Arc::new(PidIdentity::new(pid)))) }
fn desktop() -> Arc<NtObject> { NtObject::new_desktop(2, NtObject::new(NtObjectType::WindowStation, 1)).unwrap() }
fn attach(group: &Arc<ThreadGroup>, object: &Arc<NtObject>) {
    let mut thread = ThreadDesktop::new();
    thread.select(&object.desktop().unwrap().station(), object.clone(), false).unwrap();
    group.nt_default_desktop.lock().inherit_default(&thread);
}
fn released(marking: Marking) -> Option<Arc<NtObject>> {
    match marking { Marking::Marked { released } => released, Marking::Already => panic!("already marked") }
}

#[test]
fn marking_releases_the_desktop_user_once() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let (services, app) = (process(20), process(21));
    attach(&services, &object); attach(&app, &object);
    assert_eq!(payload.users(), 2);
    assert!(!super::is_system(&services));
    assert!(released(super::make_system(&services)).is_some_and(|left| Arc::ptr_eq(&left, &object)));
    assert_eq!(payload.users(), 1);
    assert!(super::is_system(&services));
    assert!(matches!(super::make_system(&services), Marking::Already), "a second marking changes nothing");
    assert_eq!(payload.users(), 1);
    // Still attached: its windows resolve the same desktop.
    assert!(services.nt_default_desktop.lock().object().is_some_and(|o| Arc::ptr_eq(&o, &object)));
    // Its final detach releases no user and is never the desktop's last.
    assert!(!services.nt_default_desktop.lock().detach().unwrap().1);
    assert_eq!(payload.users(), 1);
    assert!(app.nt_default_desktop.lock().detach().unwrap().1, "the user process is the last");
}

#[test]
fn a_system_process_attaching_later_counts_no_user() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let services = process(20);
    assert!(released(super::make_system(&services)).is_none(), "unattached: nothing released");
    attach(&services, &object);
    assert!(services.nt_default_desktop.lock().object().is_some(), "membership still inherited");
    assert_eq!(payload.users(), 0);
    assert!(!services.nt_default_desktop.lock().detach().unwrap().1);
    assert_eq!(payload.users(), 0);
}

/// Desktop close (`31fl§6`): with a service manager attached, the last
/// application leaving still leaves the desktop process the only user.
#[test]
fn a_system_process_keeps_no_desktop_open() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let (services, app, shell) = (process(20), process(21), process(22));
    attach(&services, &object); attach(&app, &object); attach(&shell, &object);
    payload.publish_root(0x0010_0001).unwrap();
    assert!(payload.adopt_root(0x0010_0001, &shell));
    let _ = super::make_system(&services);
    let _ = app.nt_default_desktop.lock().detach();
    assert!(super::super::close_after_detach(&payload, &object, &app).is_some(), "only the owner remains a user");
}

/// A marking that leaves the owner the only user arms the close like a detach.
#[test]
fn marking_consults_the_close_like_a_detach() {
    let object = desktop(); let payload = object.desktop().unwrap();
    let (services, shell) = (process(20), process(22));
    attach(&services, &object); attach(&shell, &object);
    payload.publish_root(0x0010_0001).unwrap();
    assert!(payload.adopt_root(0x0010_0001, &shell));
    let left = released(super::make_system(&services)).unwrap();
    assert!(super::super::close_after_detach(&payload, &left, &services).is_some());
}

/// The machine's object server (`31gi§8`): marking hands every system
/// process the one shutdown event, and no process end signals or replaces it.
#[test]
fn the_shutdown_event_outlives_every_process() {
    let first = super::shutdown_event();
    let (services, host, app) = (process(20), process(23), process(21));
    let _ = super::make_system(&services);
    let _ = super::make_system(&host);
    app.nt_process_done.complete();
    services.nt_process_done.complete();
    let second = super::shutdown_event();
    assert!(Arc::ptr_eq(&first, &second), "one event for the machine's lifetime");
    assert_eq!(second.kind(), NtObjectType::Event);
    let event = second.event().unwrap();
    assert!(event.is_manual_reset() && !event.is_signaled(), "no process end signals it");
}
