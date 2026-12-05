//! The session's display owner and every parentless start meet on the one
//! session desktop, so the owner's single connection serves them all,
//! however the start was launched.
use alloc::sync::{Arc, Weak};
use sched::{nt_object::{NtObject, NtObjectType, ThreadDesktop}, thread_group::ThreadGroup};
use crate::nt_compositor::membership::{Connection, Registry};
use crate::nt_compositor::TransportError;

struct Conn { owner: Weak<ThreadGroup> }
impl Connection for Conn {
    fn owner(&self) -> Option<Arc<ThreadGroup>> { self.owner.upgrade() }
    fn belongs_to(&self, group: &Arc<ThreadGroup>) -> bool { self.owner.ptr_eq(&Arc::downgrade(group)) }
}

fn task(tid: u32) -> sched::Task { sched::Task::new(tid, "session-desktop", sched::SchedClass::Normal { weight: 1024 }) }

/// The display owner (a Linux process of the session) joins and binds; a
/// start from gtk-launch under Wayland with no `DISPLAY`, one from a terminal
/// and one from a service unit each join with nothing but the exec: the
/// decision reads no environment, and the owner's connection serves all.
#[test]
fn every_parentless_start_joins_the_session_owners_display() {
    let owner = task(43000);
    assert!(super::join(&owner), "the display owner joins the session desktop");
    let registry = Registry::new();
    let conn = Arc::new(Conn { owner: Arc::downgrade(&owner.thread_group) });
    registry.insert(conn.clone(), 8).unwrap();
    for (tid, _launched_by) in [(43001, "gtk-launch, Wayland, no DISPLAY"), (43002, "terminal"), (43003, "systemd unit")] {
        let start = task(tid);
        assert!(super::join(&start));
        let served = registry.serving(&start.thread_group).ok();
        assert!(served.is_some_and(|served| Arc::ptr_eq(&served, &conn)), "start {tid} is served by the session owner");
    }
    // Joining again is idempotent for a process already on the session desktop.
    assert!(super::join(&owner));
}

/// Positive control: a process on any other desktop is not served by the
/// session's connection; it has the null display driver.
#[test]
fn a_process_off_the_session_desktop_reaches_no_display() {
    let owner = task(43100);
    assert!(super::join(&owner));
    let registry = Registry::new();
    registry.insert(Arc::new(Conn { owner: Arc::downgrade(&owner.thread_group) }), 8).unwrap();
    let other = task(43101);
    let station = NtObject::new(NtObjectType::WindowStation, 0x43_1000);
    let desktop = NtObject::new_desktop(0x43_1001, station.clone()).unwrap();
    let mut selected = ThreadDesktop::default(); selected.select(&station, desktop, false).unwrap();
    other.thread_group.nt_default_desktop.lock().inherit_default(&selected);
    *other.thread_group.nt_window_station.lock() = Some(station);
    assert_eq!(registry.serving(&other.thread_group).err(), Some(TransportError::NoDisplay));
    assert!(!super::join(&other), "a process kept on its own station is not the session's");
}
