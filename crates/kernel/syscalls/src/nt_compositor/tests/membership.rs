//! A desktop's display connection serves every process attached to the
//! desktop and outlives its binder until the desktop's last process detaches;
//! an unconnected chain or foreign desktop reaches none.
use alloc::{sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use sched::{nt_object::{NtObject, NtObjectType, ThreadDesktop}, pid::PidIdentity, thread_group::ThreadGroup};
use super::membership::{event_target, Connection, Registry};
use super::TransportError;

/// Bound connection: its binder and whether the registry retired it.
struct Conn { owner: Weak<ThreadGroup>, retired: AtomicBool }
impl Connection for Conn {
    fn owner(&self) -> Option<Arc<ThreadGroup>> { self.owner.upgrade() }
    fn belongs_to(&self, group: &Arc<ThreadGroup>) -> bool { self.owner.ptr_eq(&Arc::downgrade(group)) }
}
fn bind(reg: &Registry<Conn>, owner: &Arc<ThreadGroup>) -> Arc<Conn> {
    let conn = Arc::new(Conn { owner: Arc::downgrade(owner), retired: AtomicBool::new(false) });
    reg.insert(conn.clone(), 8).unwrap(); conn
}
/// Canonical final exit: the registry's detach, retiring what it hands back.
fn exit(reg: &Registry<Conn>, g: &Arc<ThreadGroup>) -> Vec<Arc<Conn>> {
    let mut gone = Vec::new();
    reg.detach(g, |c| { c.retired.store(true, Ordering::Release); gone.push(c) }); gone
}
fn serves(reg: &Registry<Conn>, conn: &Arc<Conn>, g: &Arc<ThreadGroup>) -> bool { reg.serving(g).is_ok_and(|c| Arc::ptr_eq(&c, conn)) }

fn group(pid: u32) -> Arc<ThreadGroup> { Arc::new(ThreadGroup::new(Arc::new(PidIdentity::new(pid)))) }
fn desktop(id: u64) -> (Arc<NtObject>, Arc<NtObject>) {
    let station = NtObject::new(NtObjectType::WindowStation, id);
    let desktop = NtObject::new_desktop(id + 1, station.clone()).unwrap(); (station, desktop)
}
/// Launcher handoff: the process selects the interactive desktop as default.
fn attach(g: &ThreadGroup, (station, desktop): &(Arc<NtObject>, Arc<NtObject>)) {
    let mut selected = ThreadDesktop::default(); selected.select(station, desktop.clone(), false).unwrap();
    g.nt_default_desktop.lock().inherit_default(&selected);
}
/// NtCreateUserProcess: the child takes the parent's default desktop.
fn create_child(parent: &ThreadGroup, pid: u32) -> Arc<ThreadGroup> {
    let child = group(pid); let selected = parent.nt_default_desktop.lock().selected();
    child.nt_default_desktop.lock().inherit_default(&selected); child
}
fn users(d: &(Arc<NtObject>, Arc<NtObject>)) -> usize { d.1.desktop().unwrap().users() }

#[test]
fn child_of_connected_parent_reaches_parent_desktop_connection() {
    let reg = Registry::new(); let notepad = group(41000); attach(&notepad, &desktop(1));
    let conn = bind(&reg, &notepad);
    let winhlp = create_child(&notepad, 41001);
    let grandchild = create_child(&winhlp, 41002);
    assert!(serves(&reg, &conn, &notepad) && serves(&reg, &conn, &winhlp) && serves(&reg, &conn, &grandchild));
}

#[test]
fn connection_outlives_its_binder_until_the_desktop_last_process_detaches() {
    let reg = Registry::new(); let d = desktop(50);
    let notepad = group(41100); attach(&notepad, &d);
    let conn = bind(&reg, &notepad);
    let winhlp = create_child(&notepad, 41101);
    let grandchild = create_child(&winhlp, 41102);
    assert_eq!(users(&d), 3);
    // The launcher exits with children attached: the desktop keeps the display.
    assert!(exit(&reg, &notepad).is_empty());
    assert!(!conn.retired.load(Ordering::Acquire)); assert_eq!(users(&d), 2);
    assert!(serves(&reg, &conn, &winhlp) && serves(&reg, &conn, &grandchild));
    // Reaped binder: the connection is served by the desktop alone.
    drop(notepad);
    assert!(serves(&reg, &conn, &winhlp));
    assert!(exit(&reg, &grandchild).is_empty()); assert!(serves(&reg, &conn, &winhlp));
    // Last attached process leaves: the connection retires and is unregistered.
    let gone = exit(&reg, &winhlp);
    assert_eq!(gone.len(), 1); assert!(Arc::ptr_eq(&gone[0], &conn));
    assert!(conn.retired.load(Ordering::Acquire)); assert_eq!(users(&d), 0);
    assert_eq!(reg.serving(&create_child(&winhlp, 41103)).err(), Some(TransportError::NoDisplay));
}

#[test]
fn binder_that_never_attached_retires_at_its_own_exit() {
    let reg = Registry::new(); let launcher = group(41200);
    let conn = bind(&reg, &launcher);
    assert!(serves(&reg, &conn, &launcher));
    assert_eq!(exit(&reg, &launcher).len(), 1); assert!(conn.retired.load(Ordering::Acquire));
}

#[test]
fn unrelated_exit_and_foreign_desktop_leave_the_connection_alone() {
    let reg = Registry::new(); let (ours, theirs) = (desktop(60), desktop(70));
    let notepad = group(41300); attach(&notepad, &ours);
    let conn = bind(&reg, &notepad);
    let other = group(41301); attach(&other, &theirs);
    assert_eq!(reg.serving(&other).err(), Some(TransportError::NoDisplay));
    // The foreign desktop's last process leaving retires nothing here.
    assert!(exit(&reg, &other).is_empty()); assert_eq!(users(&theirs), 0);
    assert!(serves(&reg, &conn, &notepad)); assert!(!conn.retired.load(Ordering::Acquire));
}

#[test]
fn unconnected_chain_and_unattached_process_reach_nothing() {
    let reg = Registry::new();
    let lone = group(41010); attach(&lone, &desktop(10));
    let other = group(41011); attach(&other, &desktop(20)); bind(&reg, &other);
    assert_eq!(reg.serving(&create_child(&lone, 41012)).err(), Some(TransportError::NoDisplay));
    assert_eq!(reg.serving(&group(41013)).err(), Some(TransportError::NoDisplay));
    assert_eq!(Registry::<Conn>::new().serving(&create_child(&other, 41014)).err(), Some(TransportError::NoDisplay));
}

#[test]
fn own_binding_wins_over_a_desktop_peer_and_one_binding_per_binder() {
    let reg = Registry::new(); let shared = desktop(30);
    let first = group(41020); attach(&first, &shared);
    let second = group(41021); attach(&second, &shared);
    let a = bind(&reg, &first); let b = bind(&reg, &second);
    assert!(serves(&reg, &b, &second) && serves(&reg, &a, &first));
    let dup = Arc::new(Conn { owner: Arc::downgrade(&first), retired: AtomicBool::new(false) });
    assert_eq!(reg.insert(dup, 8), Err(TransportError::Busy));
}

#[test]
fn inbound_record_goes_to_the_window_holder_only_on_the_same_connection() {
    let owner = group(41030); let child = group(41031); let foreign = group(41032);
    assert!(event_target(Some(owner.clone()), None, |_| panic!("no holder")).is_some_and(|g| Arc::ptr_eq(&g, &owner)));
    assert!(event_target(Some(owner.clone()), Some(owner.clone()), |_| false).is_some_and(|g| Arc::ptr_eq(&g, &owner)));
    assert!(event_target(Some(owner.clone()), Some(child.clone()), |_| true).is_some_and(|g| Arc::ptr_eq(&g, &child)));
    assert!(event_target(Some(owner.clone()), Some(foreign), |_| false).is_none());
    // Binder gone: a window its desktop's child holds still gets the record.
    assert!(event_target(None, Some(child.clone()), |_| true).is_some_and(|g| Arc::ptr_eq(&g, &child)));
    assert!(event_target(None, None, |_| true).is_none());
}

/// The desktop process keeps the display only until the desktop closes
/// (`31fl§6`): the application's exit leaves the connection serving the
/// desktop process and arms the close; once that process, told to close,
/// exits, its detach is the desktop's last and retires the connection.
#[test]
fn desktop_process_holds_the_display_only_until_the_desktop_closes() {
    let reg = Registry::new(); let d = desktop(90);
    let app = group(41900); attach(&app, &d);
    let conn = bind(&reg, &app);
    let shell = create_child(&app, 41901);
    let payload = d.1.desktop().unwrap();
    payload.publish_root(0x0020_0001).unwrap();
    assert!(payload.adopt_root(0x0020_0001, &shell));
    assert!(exit(&reg, &app).is_empty(), "the desktop process is still attached");
    let left = { let mut gone = Vec::new(); let left = reg.detach(&app, |c| gone.push(c)); assert!(gone.is_empty()); left };
    assert!(left.is_none(), "a second detach leaves nothing");
    assert!(serves(&reg, &conn, &shell));
    let close = sched::nt_object::close_after_detach(&payload, &d.1, &app).expect("owner alone arms the close");
    assert!(payload.close_due(close));
    let mut gone = Vec::new();
    let left = reg.detach(&shell, |c| { c.retired.store(true, Ordering::Release); gone.push(c) });
    assert!(left.is_some_and(|left| Arc::ptr_eq(&left, &d.1)), "detach answers the desktop left");
    assert_eq!(gone.len(), 1);
    assert!(conn.retired.load(Ordering::Acquire));
    assert_eq!(users(&d), 0);
}

#[test]
fn desktop_no_connection_serves_is_the_null_display_driver() {
    // Machine setup runs on a desktop no display ever bound: it is served by
    // the null driver, not refused as a lost connection.
    let reg = Registry::<Conn>::new(); let setup = group(41400); attach(&setup, &desktop(80));
    let error = reg.serving(&setup).err().unwrap();
    assert_eq!(error, TransportError::NoDisplay); assert!(error.null_driver());
}
