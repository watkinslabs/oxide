//! A child NT process inherits its parent's desktop and with it the desktop's
//! display connection; an unconnected chain or foreign desktop reaches none.
use alloc::{sync::Arc, vec, vec::Vec};
use sched::{nt_object::{NtObject, NtObjectType, ThreadDesktop}, pid::PidIdentity, thread_group::ThreadGroup};
use syscall::nt_compositor::{Monitor, Rect};
use super::membership::{event_target, serving};

/// Bound connection: owner plus the monitor snapshot it delivered.
struct Bound { owner: Arc<ThreadGroup>, monitors: Vec<Monitor> }

fn group(pid: u32) -> Arc<ThreadGroup> { Arc::new(ThreadGroup::new(Arc::new(PidIdentity::new(pid)))) }
fn desktop(id: u64) -> (Arc<NtObject>, Arc<NtObject>) {
    let station = NtObject::new(NtObjectType::WindowStation, id);
    let desktop = NtObject::new_desktop(id + 1, station.clone()).unwrap(); (station, desktop)
}
/// Launcher handoff: the process selects the interactive desktop as default.
fn attach(g: &ThreadGroup, (station, desktop): &(Arc<NtObject>, Arc<NtObject>)) {
    g.nt_default_desktop.lock().select(station, desktop.clone(), false).unwrap();
}
/// NtCreateUserProcess: the child takes the parent's default desktop.
fn create_child(parent: &ThreadGroup, pid: u32) -> Arc<ThreadGroup> {
    let child = group(pid); let selected = parent.nt_default_desktop.lock().clone();
    child.nt_default_desktop.lock().inherit_default(&selected); child
}
fn screen() -> Vec<Monitor> { let r = Rect { x: 0, y: 0, width: 1280, height: 800 }; vec![Monitor { monitor: r, workarea: r }] }
fn monitors(bound: &[Bound], g: &Arc<ThreadGroup>) -> Option<Vec<Monitor>> {
    serving(bound, g, |b| Some(b.owner.clone())).map(|b| b.monitors.clone())
}

#[test]
fn child_of_connected_parent_reaches_parent_desktop_connection() {
    let notepad = group(41000); attach(&notepad, &desktop(1));
    let bound = [Bound { owner: notepad.clone(), monitors: screen() }];
    let winhlp = create_child(&notepad, 41001);
    let grandchild = create_child(&winhlp, 41002);
    assert!(serving(&bound, &winhlp, |b| Some(b.owner.clone())).is_some_and(|b| Arc::ptr_eq(&b.owner, &notepad)));
    assert_eq!(monitors(&bound, &winhlp), Some(screen()));
    assert_eq!(monitors(&bound, &grandchild), Some(screen()));
}

#[test]
fn unconnected_chain_and_foreign_desktop_reach_nothing() {
    // Parent on a desktop nobody bound: the chain has no display.
    let lone = group(41010); attach(&lone, &desktop(10));
    let other = group(41011); attach(&other, &desktop(20));
    let bound = [Bound { owner: other.clone(), monitors: screen() }];
    assert_eq!(monitors(&bound, &create_child(&lone, 41012)), None);
    // A process with no desktop membership shares no connection.
    assert_eq!(monitors(&bound, &group(41013)), None);
    assert_eq!(monitors(&[], &create_child(&other, 41014)), None);
}

#[test]
fn own_binding_wins_over_a_desktop_peer() {
    let shared = desktop(30);
    let first = group(41020); attach(&first, &shared);
    let second = group(41021); attach(&second, &shared);
    let bound = [Bound { owner: first.clone(), monitors: screen() }, Bound { owner: second.clone(), monitors: Vec::new() }];
    assert!(serving(&bound, &second, |b| Some(b.owner.clone())).is_some_and(|b| Arc::ptr_eq(&b.owner, &second)));
    // An exited owner (upgrade fails) serves no peer.
    assert!(serving(&bound[..1], &create_child(&first, 41022), |_| None::<Arc<ThreadGroup>>).is_none());
}

#[test]
fn inbound_record_goes_to_the_window_holder_only_on_the_same_connection() {
    let owner = group(41030); let child = group(41031); let foreign = group(41032);
    assert!(event_target(&owner, None, |_| panic!("no holder")).is_some_and(|g| Arc::ptr_eq(&g, &owner)));
    assert!(event_target(&owner, Some(owner.clone()), |_| false).is_some_and(|g| Arc::ptr_eq(&g, &owner)));
    assert!(event_target(&owner, Some(child.clone()), |_| true).is_some_and(|g| Arc::ptr_eq(&g, &child)));
    assert!(event_target(&owner, Some(foreign), |_| false).is_none());
}
