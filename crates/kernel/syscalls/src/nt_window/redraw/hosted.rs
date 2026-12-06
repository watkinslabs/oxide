//! Hosted execution of the actual synchronous redraw walk with canonical paint state.
#![allow(dead_code, unused_imports, unexpected_cfgs)]
extern crate alloc;
pub use ipc::{win32_sysparams,win32_gdi,win32_imc,win32_window};
extern crate self as sched;
extern crate self as uaccess;
pub fn copy_from_user(_: &mut [u8], _: u64) -> Result<(), ()> { Err(()) }
mod nt_gdi { pub fn region_snapshot_for_current(_: u64) -> Result<crate::win32_window::PaintRegion, ()> { Err(()) } }
use std::sync::{Arc, Weak, Mutex, MutexGuard};
pub struct Task { tid: u32, thread_group: Arc<()> }
impl Task { fn is_nt_personality(&self) -> bool { true } }
thread_local! { static TASK: Arc<Task> = Arc::new(Task { tid: 7, thread_group: Arc::new(()) }); }
pub mod live { pub fn current() -> Option<Arc<super::Task>> { Some(super::TASK.with(Clone::clone)) } use std::sync::Arc; }
struct Entry { group: Weak<()>, windows: win32_window::WindowView, redraw: redraw::Queue }
struct Gui(Mutex<Vec<Entry>>);
impl Gui { fn lock(&self) -> MutexGuard<'_, Vec<Entry>> { self.0.lock().unwrap() } }
static GUI: Gui = Gui(Mutex::new(Vec::new()));
static TEST_LOCK: Mutex<()> = Mutex::new(());
#[path = "."]
mod redraw {
    use ipc::win32_window::WindowId;
    #[path = "../redraw.rs"]
    mod policy;
    pub(crate) use policy::*;
    #[path = "live.rs"]
    mod live;
    pub(crate) use live::for_current;
    pub(crate) mod erase {
        pub(crate) fn begin_for_current(_:u32)->u64 { unreachable!("ERASENOW executes in joined_hosted") }
    }
}

mod send {
    use super::*;
    thread_local! {
        pub static CALLS: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
        /// Each WM_PAINT's answer in order; `Ok(0)` once the script runs out.
        pub static RESULTS: std::cell::RefCell<Vec<Result<u64, ()>>> = const { std::cell::RefCell::new(Vec::new()) };
        /// What the first procedure call does before it paints.
        pub static BODY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
        pub static FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    /// The window procedure runs synchronously; a successful one validates its window.
    pub fn send_current(hwnd: u64, message: u32, wparam: u64, lparam: u64) -> Result<u64, ()> {
        assert_eq!((message, wparam, lparam), (15, 0, 0));
        assert!(GUI.0.try_lock().is_ok(), "GUI held across Send");
        if FAIL.with(|v| v.get()) { return Err(()); }
        CALLS.with(|v| v.borrow_mut().push(hwnd));
        if let Some(body) = BODY.with(|b| b.borrow_mut().take()) { body(); }
        let result = RESULTS.with(|v| { let mut v = v.borrow_mut(); if v.is_empty() { Ok(0) } else { v.remove(0) } });
        if result.is_ok() {
            with_entry(|e| { let id = win32_window::WindowId::from_raw(hwnd as u32).unwrap(); if e.windows.lock().begin_paint(id).is_ok() { e.windows.lock().end_paint(id).unwrap(); } });
        }
        result
    }
    pub fn script(results: &[Result<u64, ()>]) { RESULTS.with(|v| *v.borrow_mut() = results.to_vec()); }
}
fn with_entry<R>(f: impl FnOnce(&mut Entry) -> R) -> R {
    let task = live::current().unwrap(); let mut entries = GUI.lock();
    f(entries.iter_mut().find(|e| e.group.ptr_eq(&Arc::downgrade(&task.thread_group))).unwrap())
}
fn prepare() -> (u64, u64) {
    let task = live::current().unwrap();
    let mut state = win32_window::WindowManager::new();
    let root = state.create(7, None, 0x1000).unwrap();
    let child = state.create(7, Some(root), 0x2000).unwrap();
    for window in [root, child] {
        state.set_visible(window, true).unwrap();
        state.set_rect(window, win32_window::WindowRect { left: 0, top: 0, right: 10, bottom: 10 }).unwrap();
        state.invalidate(window, None).unwrap();
    }
    GUI.lock().push(Entry { group: Arc::downgrade(&task.thread_group), windows: win32_window::WindowView::private(state), redraw: redraw::Queue::new() });
    (root.raw() as u64, child.raw() as u64)
}

fn pending_scans() -> usize { with_entry(|e| (1..16).filter(|token| e.redraw.scan(7, *token).is_some()).count()) }

#[test]
fn redraw_live_completes_root_and_child_before_bool_success() {
    let _serial = TEST_LOCK.lock().unwrap();
    let (root, child) = prepare();
    send::script(&[Ok(0), Ok(u64::MAX)]);
    assert_eq!(redraw::for_current(root, 0, 0, 0x180), 1);
    assert_eq!(send::CALLS.with(|v| v.borrow().clone()), [root, child]);
    assert_eq!(redraw::for_current(root, 0, 0, 0x180), 1);
    assert_eq!(send::CALLS.with(|v| v.borrow().len()), 2, "nothing left to paint");
    assert_eq!(pending_scans(), 0);
}

#[test]
fn redraw_live_send_failure_and_callback_cancellation_are_false() {
    let _serial = TEST_LOCK.lock().unwrap();
    let (root, _) = prepare();
    send::FAIL.with(|v| v.set(true));
    assert_eq!(redraw::for_current(root, 0, 0, 0x180), 0);
    send::FAIL.with(|v| v.set(false));
    send::script(&[Err(())]);
    assert_eq!(redraw::for_current(root, 0, 0, 0x180), 0);
    assert_eq!(send::CALLS.with(|v| v.borrow().clone()), [root], "a cancelled reply stops the walk");
    send::script(&[Ok(0)]);
    assert_eq!(redraw::for_current(root, 0, 0, 0x140), 1);
    assert_eq!(pending_scans(), 0);
}

#[test]
fn redraw_live_immediate_zero_result_is_success_not_failure() {
    let _serial = TEST_LOCK.lock().unwrap();
    let (root, child) = prepare();
    assert_eq!(redraw::for_current(root, 0, 0, 0x180), 1);
    assert_eq!(send::CALLS.with(|v| v.borrow().clone()), [root, child]);
}

#[test]
fn redraw_live_nested_update_inside_a_procedure_keeps_the_outer_walk() {
    let _serial = TEST_LOCK.lock().unwrap();
    let (root, child) = prepare();
    // The outer WndProc is executing and invokes another UpdateWindow.
    send::BODY.with(|b| *b.borrow_mut() = Some(Box::new(move || {
        assert_eq!(pending_scans(), 1);
        assert_eq!(redraw::for_current(root, 0, 0, 0x180), 1);
    })));
    assert_eq!(redraw::for_current(root, 0, 0, 0x180), 1);
    assert_eq!(send::CALLS.with(|v| v.borrow().clone()), [root, root, child], "outer resumes past what the inner walk painted");
    assert_eq!(pending_scans(), 0);
}
