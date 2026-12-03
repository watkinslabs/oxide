//! System processes (`31fl§6`): marking releases the desktop user once, a
//! system process keeps neither a desktop nor the server generation alive,
//! and the generation's shutdown event fires only after the last user process.
use alloc::sync::Arc;
use crate::{pid::PidIdentity, thread_group::ThreadGroup};
use super::super::{NtObject, NtObjectType, ThreadDesktop};
use super::{Marking, Shutdown};

fn process(pid: u32) -> Arc<ThreadGroup> { Arc::new(ThreadGroup::new(Arc::new(PidIdentity::new(pid)))) }
fn desktop() -> Arc<NtObject> { NtObject::new_desktop(2, NtObject::new(NtObjectType::WindowStation, 1)).unwrap() }
fn event(id: u64) -> Arc<NtObject> { NtObject::new_event(id, true, false) }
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
    assert!(payload.adopt_root(0x0010_0001, &shell));
    let left = released(super::make_system(&services)).unwrap();
    assert!(super::super::close_after_detach(&payload, &left, &services).is_some());
}

#[test]
fn a_system_process_is_not_a_user_process() {
    let (app, services) = (process(21), process(20));
    let _ = super::make_system(&services);
    assert!(super::is_user_process(&app, true));
    assert!(!super::is_user_process(&app, false), "a Linux process is never one");
    assert!(!super::is_user_process(&services, true));
    app.nt_process_done.complete();
    assert!(!super::is_user_process(&app, true), "an ended process is not running");
}

/// The generation's event: one shared, manual-reset, clear until the last
/// user process has been gone for the grace period.
#[test]
fn shutdown_fires_once_after_the_last_user_process() {
    let mut s = Shutdown::new();
    assert_eq!(s.user_left(0), None, "no system process: nothing to signal");
    let first = s.event(event(1));
    assert!(Arc::ptr_eq(&s.event(event(2)), &first), "one event per generation");
    assert!(first.event().unwrap().is_manual_reset() && !first.event().unwrap().is_signaled());
    assert_eq!(s.user_left(2), None, "user processes remain");
    let armed = s.user_left(0).unwrap();
    assert!(Arc::ptr_eq(&s.due(armed, 0).unwrap(), &first));
    assert!(s.due(armed, 0).is_none(), "consumed once");
    // The next marking starts a new generation with a fresh event.
    assert!(s.current().is_none());
    assert!(!Arc::ptr_eq(&s.event(event(3)), &first));
}

#[test]
fn a_user_process_in_the_grace_period_cancels_the_shutdown() {
    let mut s = Shutdown::new();
    let _ = s.event(event(1));
    let first = s.user_left(0).unwrap();
    assert!(s.due(first, 1).is_none(), "a user process started meanwhile");
    assert!(s.current().is_some(), "the generation goes on");
    // A user that started and ended in the grace re-arms from its own exit.
    let a = s.user_left(0).unwrap();
    let b = s.user_left(0).unwrap();
    assert_ne!(a, b);
    assert!(s.due(a, 0).is_none(), "superseded");
    assert!(s.due(b, 0).is_some());
    // A running user disarms what is pending.
    let mut s = Shutdown::new();
    let _ = s.event(event(1));
    let armed = s.user_left(0).unwrap();
    assert_eq!(s.user_left(1), None);
    assert!(s.due(armed, 0).is_none());
    // A shutdown that cannot be timed is disarmed.
    let armed = s.user_left(0).unwrap();
    s.disarm(armed);
    assert!(s.due(armed, 0).is_none());
    assert!(s.current().is_some());
}

#[test]
fn the_kernel_shutdown_event_is_shared() {
    let (first, second) = (super::shutdown_event(), super::shutdown_event());
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(first.kind(), NtObjectType::Event);
}
