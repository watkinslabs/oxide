//! Joined hosted scroll boundary.
//!
//! Production raw adapter, live state path, action consumer and concrete sink.
//! Scheduler, usercopy, the synchronous position transaction and raster
//! observation are fixture seams.
#![allow(dead_code, unused_imports, unused_mut, unexpected_cfgs)]

extern crate alloc;
extern crate ipc as ipc_types;
extern crate self as ipc;
extern crate self as sched;
extern crate self as uaccess;
#[path="refresh_hosted.rs"] mod refresh_hosted;
pub mod nt_user_callback {
    /// The client callback-table ids the code under test issues.
    pub(crate) const NT_USER_CALL_WIN_EVENT_HOOK:u32=3;
    pub(crate) const NT_USER_DRAW_SCROLL_BAR:u32=8;
    pub mod sync {
    pub enum Entry{Dispatcher{id:u32}}
    pub struct Reply;
    pub(crate) use crate::refresh_hosted::call;
}}
pub mod nt_compositor {pub mod caret {
    pub fn publish_current(hwnd:u64,snapshot:&syscall::nt_compositor::caret::Snapshot)->bool{
        assert!(crate::nt_window::GUI.0.try_lock().is_ok());
        crate::CARET_CALLS.with(|calls|calls.borrow_mut().push((hwnd,snapshot.visible)));
        crate::CARET_SNAPSHOTS.with(|snapshots|snapshots.borrow_mut().push(snapshot.clone()));true
    }
}}

pub use ipc_types::{win32_gdi, win32_window, win32_imc};

use std::cell::{Cell, RefCell};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

pub mod thread_group { pub struct ThreadGroup; }

pub struct Task { pub tid: u64, pub thread_group: Arc<thread_group::ThreadGroup> }
impl Task { pub fn is_nt_personality(&self) -> bool { true } }

thread_local! {
    static CURRENT: RefCell<Option<&'static Task>> = const { RefCell::new(None) };
    static POSITION_CALLS: Cell<usize> = const { Cell::new(0) };
    static POSITION_RESULT: Cell<u64> = const { Cell::new(1) };
    static POSITION_BODY: RefCell<Option<Box<dyn FnMut(u64)>>> = const { RefCell::new(None) };
    static RASTER: RefCell<Vec<(u64, i32, win32_window::ScrollState, bool)>> = const { RefCell::new(Vec::new()) };
    static CURSOR_CALLS: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    static SEND_CALLS: RefCell<Vec<(u64,u32,u64,u64)>> = const { RefCell::new(Vec::new()) };
    static SEND_RESULT: Cell<u64> = const { Cell::new(u64::MAX) };
    static RASTER_FAIL: Cell<bool> = const { Cell::new(false) };
    static CARET_SNAPSHOTS:RefCell<Vec<syscall::nt_compositor::caret::Snapshot>>=const{RefCell::new(Vec::new())};
    static CARET_CALLS:RefCell<Vec<(u64,bool)>>=const{RefCell::new(Vec::new())};
    static TRACK_CALLS:RefCell<Vec<(u64,u32,u64)>>=const{RefCell::new(Vec::new())};
    static EVENTS:RefCell<Vec<(u32,u64,i32)>>=const{RefCell::new(Vec::new())};
    static RECORD_SENDS:RefCell<Vec<(u64,u32,u64,[u8;40])>>=const{RefCell::new(Vec::new())};
}

// `setup` replaces the hosted GUI vector, while CURRENT is thread-local. A
// guard must span each complete scenario so parallel libtest workers cannot
// pair one scenario's current task with another scenario's GUI entry.
static TEST_LOCK: Mutex<()> = Mutex::new(());

pub mod live { pub fn current() -> Option<&'static super::Task> { super::CURRENT.with(|c| *c.borrow()) } }

pub fn get_user_u32(address:u64)->Result<u32,()> {
    let mut bytes=[0;4];copy_from_user(&mut bytes,address)?;Ok(u32::from_le_bytes(bytes))
}

pub fn copy_from_user(dst: &mut [u8], address: u64) -> Result<(), ()> {
    if address == 0 { return Err(()); }
    // Hosted fixture pointers are created by `user_info`; production usercopy
    // remains the real uaccess implementation in the kernel target.
    unsafe { core::ptr::copy_nonoverlapping(address as *const u8, dst.as_mut_ptr(), dst.len()); }
    Ok(())
}

pub fn copy_to_user(address: u64, src: &[u8]) -> Result<(), ()> {
    if address == 0 { return Err(()); }
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), address as *mut u8, src.len()); }
    Ok(())
}

pub(crate) struct Lock<T>(pub(crate) Mutex<T>);
impl<T> Lock<T> {
    pub(crate) fn lock(&self) -> MutexGuard<'_, T> { self.0.lock().unwrap() }
}

#[path = "."]
pub mod nt_window {
    use super::*;

    pub const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
    #[path="../paint_prepare.rs"] pub(crate) mod paint_prepare;
    #[path="../paint_callbacks.rs"] pub(crate) mod paint_callbacks;
    #[path="../redraw/erase.rs"] pub(crate) mod erase;
    pub(crate) mod redraw {pub(crate) use super::erase;}

    pub struct Wait;
    impl Wait { pub fn wake_all(&self) {} }

    pub(crate) struct GuiEntry {
        pub(crate) group: Weak<thread_group::ThreadGroup>,
        pub(crate) windows: win32_window::WindowView,
        pub(crate) paint_callbacks:paint_callbacks::Queue,
        pub(crate) wait:Wait,
    }

    pub(crate) static GUI: Lock<Vec<GuiEntry>> = Lock(Mutex::new(Vec::new()));

    #[path="../show_window/tests/commit.rs"] pub(crate) mod show_window_commit;
    /// The show owner seam: the visibility change its position commit makes.
    pub mod show_window {
        pub(crate) use super::show_window_commit as commit;
        pub fn show_for_current(hwnd:u64,cmd:u32)->u64 {
            let Some(id)=super::win32_window::WindowId::from_raw(hwnd as u32) else{return 0;};
            let mut entries=super::GUI.lock();let state=&mut entries[0].windows.lock();
            let (Some(record),Some(rect))=(state.get(id),state.rect(id)) else{return 0;};
            let visible=cmd!=0;let flags=0x0017|if visible{0x0040}else{0x0080};
            let change=super::win32_window::WindowPosition{window:id,rect,client:None,order:None,visible:Some(visible),flags};
            state.apply_position(7,change).map_or(0,|()|record.is_visible() as u64)
        }
    }
    pub fn enable_window_for_current(hwnd:u64,enabled:bool)->Option<win32_window::EnableOutcome> {
        let id=win32_window::WindowId::from_raw(hwnd as u32)?;
        GUI.lock()[0].windows.lock().enable_window(id,enabled).ok()
    }
    pub fn nonclient_scroll_context_for_current(_:u64)->Option<crate::nt_gdi::nonclient_scroll::Context> {
        panic!("accessibility geometry is outside this fixture")
    }
    pub(crate) fn valid_window(hwnd:u64)->Option<win32_window::WindowId>{u32::try_from(hwnd).ok().and_then(win32_window::WindowId::from_raw)}
    pub(crate) mod settings {pub fn snapshot_caret_blink_time()->u32{win32_window::DEFAULT_CARET_BLINK_MS}use super::win32_window;}
    #[path="../caret.rs"] mod caret_contract;
    #[path="../caret"] pub(crate) mod caret {
        pub(crate) use super::caret_contract::*;
        #[path="live.rs"]pub(crate) mod live;
        #[path="publish.rs"]pub(crate) mod publish;
    }

    pub mod send {
        /// The parent's procedure answers `SEND_RESULT` synchronously; no GUI lock is held across it.
        pub fn send_for_current(hwnd:u64,message:u32,wparam:u64,lparam:u64)->u64 {
            assert!(super::GUI.0.try_lock().is_ok());
            crate::SEND_CALLS.with(|calls|calls.borrow_mut().push((hwnd,message,wparam,lparam)));
            crate::SEND_RESULT.with(|result|result.get())
        }
        pub(crate) const RECORD_BYTES:usize=40;
        /// A send whose lParam is a record it owns; the record is what the procedure reads.
        pub fn send_record_current(hwnd:u64,message:u32,wparam:u64,record:[u8;RECORD_BYTES])->Result<u64,()> {
            assert!(super::GUI.0.try_lock().is_ok());
            crate::RECORD_SENDS.with(|calls|calls.borrow_mut().push((hwnd,message,wparam,record)));
            Ok(crate::SEND_RESULT.with(|result|result.get()))
        }
    }

    pub mod position {
        use super::*;
        use ipc::win32_window::WindowRect;

        #[derive(Clone, Copy)]
        pub struct Context { pub rect: WindowRect, pub parent: Option<u64>, pub style: u32, pub visible: bool }

        pub fn position_context_for_current(hwnd: u64) -> Option<Context> {
            let task = crate::live::current()?;
            let entries = super::GUI.lock();
            let entry = entries.iter().find(|e| e.group.upgrade().is_some_and(|g| Arc::ptr_eq(&g, &task.thread_group)))?;
            let id = win32_window::WindowId::from_raw(u32::try_from(hwnd).ok()?)?;
            let state = entry.windows.lock();
            let record = state.get(id)?;
            let context = Context { rect: state.rect(id)?, parent: record.parent.map(|p| p.raw() as u64), style: record.style, visible: record.is_visible() };
            Some(context)
        }

        /// The synchronous transaction: its window-procedure calls (the fixture
        /// body) run before it answers, with no GUI lock held.
        pub fn position_apply_for_current(request: crate::nt_wine_window::position::Request) -> u64 {
            assert!(super::GUI.0.try_lock().is_ok(), "GUI held across the position transaction");
            assert_eq!(request.flags & 0x0020, 0x0020, "a scroll-bar frame change is SWP_FRAMECHANGED");
            POSITION_CALLS.with(|calls| calls.set(calls.get() + 1));
            let body = POSITION_BODY.with(|b| b.borrow_mut().take());
            if let Some(mut body) = body { body(request.hwnd); }
            POSITION_RESULT.with(|r| r.get())
        }
    }

    #[path = "."]
    pub(crate) mod scroll {
        #[path = "proc_abi.rs"] pub(crate) mod proc_abi;
        #[path = "control_input.rs"] pub(crate) mod control_input;
        #[path = "control_query.rs"] pub(crate) mod control_query;
        #[path="control_geometry.rs"]pub(crate) mod control_geometry;
        #[path="control_focus.rs"]pub(crate) mod control_focus;
        #[path = "control_draw.rs"] pub(crate) mod control_draw;
        #[path = "control_refresh.rs"] pub(crate) mod control_refresh;
        #[path = "control_proc.rs"] pub(crate) mod control_proc;
        #[path = "control_set.rs"] pub(crate) mod control_set;
        pub(crate) mod control_paint {
            pub(crate) fn for_current(_:u64,_:u64)->u64 { panic!("control paint outside input fixture") }
        }
        /// The modal loop is kernel-only; the fixture records what the
        /// procedure hands it. Its decisions are the tracker's ipc tests.
        pub(crate) mod track_live {
            pub(crate) fn track_control(hwnd:u64,lparam:u64){crate::TRACK_CALLS.with(|calls|calls.borrow_mut().push((hwnd,0x201,lparam)));}
            pub(crate) fn control_event(hwnd:u64,message:u32,lparam:u64){crate::TRACK_CALLS.with(|calls|calls.borrow_mut().push((hwnd,message,lparam)));}
        }
        #[path = "bar_raw.rs"] pub(crate) mod bar_raw;
        #[path = "bar_live.rs"] pub(crate) mod bar_live;
        pub(crate) const SBM_SETSCROLLINFO: u32 = 0x00e9;
        #[path = "actions.rs"] mod actions;
        pub(crate) use actions::{ScrollActionSink, consume_actions};
        #[path = "raw.rs"]
        pub(crate) mod raw;
        #[path = "kernel.rs"]
        pub(crate) mod kernel;
        pub(crate) use kernel::dispatch;
        pub(crate) use raw::{decode_scroll_info, encode_scroll_info, SCROLLINFO_BYTES};
        #[path = "live.rs"]
        pub(crate) mod live;
        #[path = "sink.rs"]
        pub(crate) mod sink;
    }
}

pub mod nt_wine_window {
    pub mod hook_raw { pub mod kernel {
        pub fn notify_object_event(event:u32,hwnd:u64,object:i32){
            assert!(crate::nt_window::GUI.0.try_lock().is_ok());
            crate::EVENTS.with(|events|events.borrow_mut().push((event,hwnd,object)));
        }
    }}
    pub mod cursor_raw {
        pub enum SetCursorStep {OemCursor{id:u32,beep:bool}}
        pub fn apply_default_step(step:SetCursorStep)->u64 {
            assert!(crate::nt_window::GUI.0.try_lock().is_ok());
            let SetCursorStep::OemCursor{id,beep}=step;assert!(!beep);
            crate::CURSOR_CALLS.with(|calls|calls.borrow_mut().push(id));0x1234_5678_9abc_def0
        }
    }
    pub mod position {
        use ipc::win32_window::WindowRect;
        #[derive(Clone, Copy)] pub struct Request { pub hwnd: u64, pub rect: WindowRect, pub order: Option<()>, pub visible: Option<bool>, pub flags: u32 }
    }
}

pub mod nt_gdi {
    use super::*;
    pub(crate) use crate::refresh_hosted::{get_dc_ex_for_current,release_dc_lease_for_current};
    pub mod nonclient_scroll {
        #[derive(Clone,Copy)] pub struct Context {pub metrics:ipc::win32_gdi::ScrollMetrics}
        pub fn bounds(_:Context,_:i32)->Result<Option<ipc::win32_gdi::Rect>,()> {
            panic!("accessibility geometry is outside this fixture")
        }
    }
    pub fn repaint_nonclient_scroll_for_current(hwnd: u64, bar: i32, state: win32_window::ScrollState, interior: bool) -> bool {
        RASTER.with(|r| r.borrow_mut().push((hwnd, bar, state, interior)));
        !RASTER_FAIL.with(|f| f.get())
    }
}

fn user_info(info: win32_window::ScrollInfo) -> u64 {
    let bytes = nt_window::scroll::encode_scroll_info(info);
    Box::into_raw(Box::new(bytes)) as u64
}

fn current(group: &Arc<thread_group::ThreadGroup>, tid: u64) {
    let task = Box::leak(Box::new(Task { tid, thread_group: Arc::clone(group) }));
    CURRENT.with(|c| *c.borrow_mut() = Some(task));
    POSITION_CALLS.with(|c| c.set(0));
    POSITION_RESULT.with(|r| r.set(1));
    POSITION_BODY.with(|b| *b.borrow_mut() = None);
    RASTER.with(|r| r.borrow_mut().clear());
    RASTER_FAIL.with(|f| f.set(false));
    CURSOR_CALLS.with(|calls|calls.borrow_mut().clear());SEND_CALLS.with(|calls|calls.borrow_mut().clear());
    SEND_RESULT.with(|result|result.set(u64::MAX));
    refresh_hosted::reset();
    CARET_CALLS.with(|calls|calls.borrow_mut().clear());CARET_SNAPSHOTS.with(|snapshots|snapshots.borrow_mut().clear());
    TRACK_CALLS.with(|calls|calls.borrow_mut().clear());
    EVENTS.with(|events|events.borrow_mut().clear());RECORD_SENDS.with(|calls|calls.borrow_mut().clear());
}

fn setup() -> (Arc<thread_group::ThreadGroup>, u64) { setup_with_style(false) }

fn setup_with_style(vertical_style: bool) -> (Arc<thread_group::ThreadGroup>, u64) {
    let group = Arc::new(thread_group::ThreadGroup);
    let mut state = win32_window::WindowManager::new();
    let hwnd = state.create(7, None, 0).unwrap();
    if vertical_style { state.set_window_styles(hwnd, 0x0020_0000, 0).unwrap(); }
    state.set_rect(hwnd, win32_window::WindowRect { left: 0, top: 0, right: 640, bottom: 480 }).unwrap();
    *nt_window::GUI.0.lock().unwrap() = vec![nt_window::GuiEntry {
        group: Arc::downgrade(&group), windows: win32_window::WindowView::private(state),
        paint_callbacks:nt_window::paint_callbacks::Queue::new(),wait:nt_window::Wait,
    }];
    current(&group, 7);
    (group, hwnd.raw() as u64)
}

fn set(args: [u64; 4]) -> u64 {
    let result = nt_window::scroll::dispatch(0x1581, args).unwrap();
    result
}

/// The window procedures the frame change runs, each observing that the
/// interior repaint has not happened yet.
fn three_procedure_calls() {
    POSITION_BODY.with(|b| *b.borrow_mut() = Some(Box::new(|_| {
        for _ in 0..3 { assert!(RASTER.with(|r| r.borrow().is_empty()), "raster before the frame change completed"); }
    })));
}

#[test]
fn joined_visible_scroll_runs_raw_state_frame_change_then_raster_and_saved_result() {
    let _serial = TEST_LOCK.lock().unwrap();
    let (_group, hwnd) = setup();
    three_procedure_calls();
    let info = user_info(win32_window::ScrollInfo { cb_size: 28, mask: win32_window::SIF_RANGE | win32_window::SIF_PAGE | win32_window::SIF_POS, min: 0, max: 100, page: 10, pos: 90, track_pos: 0 });
    // The frame change completes inside the call; the interior repaint and
    // the saved result follow it in the same call.
    assert_eq!(set([hwnd, win32_window::SB_VERT as u64, info, 1]), 90);
    assert_eq!(POSITION_CALLS.with(|c| c.get()), 1);
    assert!(POSITION_BODY.with(|b| b.borrow().is_none()), "the frame change ran its procedures");
    RASTER.with(|r| { let calls = r.borrow(); assert_eq!(calls.len(), 1);
        assert_eq!((calls[0].0, calls[0].1), (hwnd, win32_window::SB_VERT)); assert!(calls[0].3, "interior repaint"); });
    assert!(EVENTS.with(|e| e.borrow().is_empty()), "a bar the frame change showed announces nothing");
}

#[test]
fn joined_hidden_and_no_redraw_complete_without_raster() {
    let _serial = TEST_LOCK.lock().unwrap();
    let (_group, hwnd) = setup_with_style(true);
    {
        let entries = nt_window::GUI.lock();
        let id = win32_window::WindowId::from_raw(hwnd as u32).unwrap();
        assert!(entries[0].windows.lock().owned_scroll_state(id, win32_window::SB_VERT).unwrap().visible);
    }
    let hidden = user_info(win32_window::ScrollInfo { cb_size: 28, mask: win32_window::SIF_RANGE | win32_window::SIF_PAGE, min: 0, max: 0, page: 1, pos: 0, track_pos: 0 });
    assert_eq!(set([hwnd, win32_window::SB_VERT as u64, hidden, 1]), 0);
    assert_eq!(POSITION_CALLS.with(|c| c.get()), 1);
    assert!(RASTER.with(|r| r.borrow().is_empty()));

    let shown_no_redraw = user_info(win32_window::ScrollInfo { cb_size: 28, mask: win32_window::SIF_RANGE | win32_window::SIF_PAGE, min: 0, max: 100, page: 10, pos: 0, track_pos: 0 });
    assert_eq!(set([hwnd, win32_window::SB_VERT as u64, shown_no_redraw, 0]), 0);
    assert_eq!(POSITION_CALLS.with(|c| c.get()), 2);
    assert!(RASTER.with(|r| r.borrow().is_empty()));
}

#[test]
fn joined_failed_frame_change_answers_zero_without_raster() {
    let _serial = TEST_LOCK.lock().unwrap();
    let (_group, hwnd) = setup();
    POSITION_RESULT.with(|r| r.set(0));
    let info = user_info(win32_window::ScrollInfo { cb_size: 28, mask: win32_window::SIF_RANGE | win32_window::SIF_PAGE | win32_window::SIF_POS, min: 0, max: 100, page: 10, pos: 40, track_pos: 0 });
    assert_eq!(set([hwnd, win32_window::SB_VERT as u64, info, 1]), 0);
    assert_eq!(POSITION_CALLS.with(|c| c.get()), 1);
    assert!(RASTER.with(|r| r.borrow().is_empty()));
}

#[test]
fn joined_foreign_thread_is_allowed_and_deleted_root_never_answers_saved_result() {
    let _serial = TEST_LOCK.lock().unwrap();
    let (group, hwnd) = setup();
    current(&group, 8);
    let info = user_info(win32_window::ScrollInfo { cb_size: 28, mask: win32_window::SIF_RANGE | win32_window::SIF_PAGE, min: 0, max: 100, page: 10, pos: 0, track_pos: 0 });
    assert_eq!(set([hwnd, win32_window::SB_VERT as u64, info, 1]), 0);
    assert_eq!(POSITION_CALLS.with(|c| c.get()), 1);
    assert_eq!(RASTER.with(|r| r.borrow().len()), 1);

    current(&group, 7);
    assert_eq!(set([hwnd, win32_window::SB_VERT as u64, info, 1]), 0);
    assert_eq!(POSITION_CALLS.with(|c| c.get()), 0);
    assert_eq!(RASTER.with(|r| r.borrow().len()), 1);

    // A procedure run by the frame change destroys the window: the saved
    // result is not answered and nothing is rastered for the dead window.
    let (_group, hwnd) = setup();
    POSITION_BODY.with(|b| *b.borrow_mut() = Some(Box::new(|hwnd| {
        let id = win32_window::WindowId::from_raw(hwnd as u32).unwrap();
        nt_window::GUI.lock()[0].windows.lock().destroy(id).unwrap();
    })));
    let info = user_info(win32_window::ScrollInfo { cb_size: 28, mask: win32_window::SIF_RANGE | win32_window::SIF_PAGE | win32_window::SIF_POS, min: 0, max: 100, page: 10, pos: 30, track_pos: 0 });
    assert_eq!(set([hwnd, win32_window::SB_VERT as u64, info, 1]), 0);
    assert_eq!(POSITION_CALLS.with(|c| c.get()), 1);
    assert!(RASTER.with(|r| r.borrow().is_empty()));
}

#[test]
fn unchanged_redraw_and_arrow_only_refresh_reach_the_real_action_sink() {
    let _serial = TEST_LOCK.lock().unwrap();
    let (_group, hwnd) = setup_with_style(true);
    let id = win32_window::WindowId::from_raw(hwnd as u32).unwrap();
    let initial = win32_window::ScrollInfo { cb_size: 28, mask: win32_window::SIF_ALL,
        min: 0, max: 100, page: 10, pos: 50, track_pos: 0 };
    nt_window::GUI.lock()[0].windows.lock().set_owned_scroll_info(id, win32_window::SB_VERT, initial, false).unwrap();
    let info = user_info(initial);
    assert_eq!(set([hwnd, win32_window::SB_VERT as u64, info, 1]), 50);
    assert_eq!(RASTER.with(|r| r.borrow().len()), 1);
    assert!(RASTER.with(|r| r.borrow()[0].3));
    RASTER.with(|r| r.borrow_mut().clear());
    nt_window::GUI.lock()[0].windows.lock().set_scroll_flags(id, win32_window::SB_VERT, win32_window::ESB_DISABLE_BOTH).unwrap();
    let info = user_info(win32_window::ScrollInfo { mask: win32_window::SIF_RANGE | win32_window::SIF_POS, pos: 70, ..initial });
    assert_eq!(set([hwnd, win32_window::SB_VERT as u64, info, 0]), 70);
    RASTER.with(|r| { let calls = r.borrow(); assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].2.flags, win32_window::ESB_ENABLE_BOTH); assert!(!calls[0].3); });
    assert_eq!(POSITION_CALLS.with(|c| c.get()), 0);
    // Only the redrawn call announced a value change, for the vertical bar.
    assert_eq!(EVENTS.with(|e| e.borrow().clone()), vec![(0x800e, hwnd, -5)]);
}

#[path="tests/bar_visibility.rs"] mod bar_visibility;

#[path="tests/sizegrip.rs"] mod sizegrip;
#[path="tests/control_query.rs"] mod control_query;
#[path="tests/control_refresh.rs"] mod control_refresh;
#[path="tests/control_keyboard.rs"] mod control_keyboard;

#[path="tests/control_focus.rs"]mod control_focus;
#[path="tests/control_track.rs"]mod control_track;
#[path="tests/control_set.rs"]mod control_set;
