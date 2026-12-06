use std::sync::{Arc, Weak, Mutex, MutexGuard};
use std::cell::RefCell;
use ipc::win32_window::{WindowManager, WindowId, MessageFilter, WinMessage};
use ipc::win32_window::hardware::{ClickRecord, ProcCall};
use syscall::nt::{NtCall, NtWindowCall};
static SERIAL: Mutex<()> = Mutex::new(());
static CALLS: Mutex<Vec<ProcCall>> = Mutex::new(Vec::new());
/// What every window procedure does before answering, with no GUI lock held.
static DURING: Mutex<Option<fn(&ProcCall)>> = Mutex::new(None);
/// A window the first procedure call destroys.
static TARGET: Mutex<Option<WindowId>> = Mutex::new(None);
static HITS: Mutex<Vec<(u32, i32)>> = Mutex::new(Vec::new());
struct Lock<T>(Mutex<T>);
impl<T> Lock<T> {
    const fn new(value: T) -> Self { Self(Mutex::new(value)) }
    fn lock(&self) -> MutexGuard<'_, T> { self.0.lock().unwrap() }
    fn unlocked(&self) -> bool { self.0.try_lock().is_ok() }
}
struct Wait;
impl Wait { fn wake_all(&self) {} }
pub struct ThreadGroup;
pub struct Task { pub tid: usize, pub thread_group: Arc<ThreadGroup> }
impl Task { pub fn is_nt_personality(&self) -> bool { true } }
thread_local! { static CURRENT: RefCell<Option<Arc<Task>>> = const { RefCell::new(None) }; }
pub mod live {
    pub fn current() -> Option<std::sync::Arc<crate::Task>> { crate::CURRENT.with(|value| value.borrow().clone()) }
}
pub fn monotonic_ns() -> u64 { 1_000_000 }

#[path = "../../src/nt_window"]
mod nt_window {
    use super::*;
    pub const STATUS_PENDING: u64 = 0x103;
    pub struct HostedWindows(Mutex<WindowManager>);
    impl HostedWindows {
        pub(crate) fn new(mut state: WindowManager) -> Self {
            state.enter_process(1);
            state.enter_thread(live::current().map(|task| task.tid as u64));
            Self(Mutex::new(state))
        }
        pub(crate) fn lock(&self) -> MutexGuard<'_, WindowManager> {
            let mut state = self.0.lock().unwrap();
            state.enter_process(1);
            state.enter_thread(live::current().map(|task| task.tid as u64));
            state
        }
    }
    pub struct GuiEntry {
        pub group: Weak<ThreadGroup>, pub windows: HostedWindows, pub wait: Arc<Wait>, pub foreground: bool,
        pub hardware: Option<hardware::PendingHardware>, pub last_click: Option<ClickRecord>, pub menu_tracking: Option<()>,
    }
    pub static GUI: Lock<Vec<GuiEntry>> = Lock::new(Vec::new());
    pub static USER_SETTINGS: Lock<ipc::win32_window::UserSettings> = Lock::new(ipc::win32_window::UserSettings::new());
    pub fn message_filter(state: &WindowManager, hwnd: u64, first: u32, last: u32) -> Option<MessageFilter> {
        let hwnd = if hwnd == 0 { None } else { Some(WindowId::from_raw(u32::try_from(hwnd).ok()?)?) };
        state.validate_message_filter(hwnd).ok()?;
        Some(MessageFilter { hwnd, first, last })
    }
    pub mod send {
        use super::*;
        /// The window procedure answers synchronously on the calling thread.
        pub fn send_current(hwnd: u64, message: u32, wparam: u64, lparam: u64) -> Result<u64, ()> {
            assert!(GUI.unlocked(), "user procedure called with GUI locked");
            let call = ProcCall { hwnd: hwnd as u32, message, wparam, lparam: lparam as i64 };
            CALLS.lock().unwrap().push(call);
            let value = if message == ipc::win32_window::WM_NCHITTEST {
                HITS.lock().unwrap().iter().find(|(id, _)| *id == hwnd as u32).expect("missing declared hit-test reply").1 as i64 as u64
            } else { 0 };
            let during = *DURING.lock().unwrap();
            if let Some(during) = during { during(&call); }
            Ok(value)
        }
    }
    #[path = "activation/rules.rs"]
    mod activation_rules;
    /// The activation owner at this boundary: a mouse activation makes the
    /// window active and its process the foreground one. The sends it makes
    /// are `activation::flow`'s, covered by its own sequence tests.
    pub mod activation {
        use super::*;
        pub fn activate_for_current(root: WindowId, _mouse: bool) -> bool {
            let mut entries = GUI.lock();
            if entries[0].windows.lock().set_active(Some(root)).is_err() { return false; }
            super::activation_rules::set_foreground(entries.iter_mut().map(|entry| &mut entry.foreground), Some(0));
            true
        }
    }
    #[path = "hardware"]
    pub mod hardware {
        #[path = "trace_off.rs"]
        mod trace;
        #[path = "context.rs"]
        mod context;
        #[path = "live.rs"]
        mod live;
        pub(crate) use live::{process_for_current, PendingHardware, Selected, Stage};
    }
}
fn setup() {
    let task = Arc::new(Task { tid: 41, thread_group: Arc::new(ThreadGroup) });
    CURRENT.with(|current| *current.borrow_mut() = Some(task.clone()));
    let mut entries = nt_window::GUI.lock();
    entries.clear();
    entries.push(nt_window::GuiEntry { group: Arc::downgrade(&task.thread_group), windows: nt_window::HostedWindows::new(WindowManager::new()),
        wait: Arc::new(Wait), foreground: true, hardware: None, last_click: None, menu_tracking: None });
    CALLS.lock().unwrap().clear(); HITS.lock().unwrap().clear();
    *DURING.lock().unwrap() = None;
    *TARGET.lock().unwrap() = None;
}
fn window(parent: Option<WindowId>, rect: (i32, i32, i32, i32), hit: i32) -> WindowId {
    window_for_thread(41, parent, rect, hit)
}
fn window_for_thread(tid: u64, parent: Option<WindowId>, rect: (i32, i32, i32, i32), hit: i32) -> WindowId {
    use ipc::win32_window::{WindowRect, styles::{WS_CHILD, WS_VISIBLE}};
    let mut entries = nt_window::GUI.lock();
    let state = &mut entries[0].windows.lock();
    let id = state.create(tid, parent, 1).unwrap();
    state.set_style_bits(id, WS_VISIBLE | if parent.is_some() { WS_CHILD } else { 0 }, 0).unwrap();
    state.set_rect(id, WindowRect { left: rect.0, top: rect.1, right: rect.2, bottom: rect.3 }).unwrap();
    HITS.lock().unwrap().push((id.raw(), hit));
    id
}
fn peek_mouse(remove: bool) -> nt_window::hardware::Stage {
    peek_range(remove, ipc::win32_window::WM_LBUTTONDOWN, ipc::win32_window::WM_LBUTTONDOWN)
}
fn peek_range(remove: bool, first: u32, last: u32) -> nt_window::hardware::Stage {
    peek_filtered(remove, 0, first, last)
}
fn peek_filtered(remove: bool, hwnd: u64, first: u32, last: u32) -> nt_window::hardware::Stage {
    let request = NtCall { service: syscall::nt::NtService::PeekMessage,
        args: syscall::SyscallArgs { a0: 0, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 } };
    let operation = NtWindowCall::Peek { message: syscall::UserPtr::new(0x1000).unwrap(), hwnd,
        first, last, remove: u32::from(remove) };
    let _ = request;
    nt_window::hardware::process_for_current(operation)
}
fn queued_button() -> WinMessage {
    nt_window::GUI.lock()[0].windows.lock().peek_for_thread(41,
        MessageFilter { hwnd: None, first: ipc::win32_window::WM_LBUTTONDOWN,
            last: ipc::win32_window::WM_LBUTTONDOWN }, false).unwrap()
}

/// Every procedure call sees the ladder still parked in the GUI entry, where a
/// retrieval nested inside the procedure would find it.
fn parked_during_calls(_: &ProcCall) { assert!(nt_window::GUI.lock()[0].hardware.is_some(), "ladder not parked across the call"); }
/// The first procedure call destroys `TARGET`.
fn destroy_target(_: &ProcCall) {
    let target = TARGET.lock().unwrap().take();
    if let Some(target) = target { nt_window::GUI.lock()[0].windows.lock().destroy(target).unwrap(); }
}

fn raw_button(window: WindowId, x: i32, y: i32) {
    let message = WinMessage { hwnd: Some(window), message: ipc::win32_window::WM_LBUTTONDOWN,
        wparam: 1, lparam: ipc::win32_window::hardware::make_point(x, y) };
    nt_window::GUI.lock()[0].windows.lock().post_input_to_window(window, message).unwrap();
}

fn selected(stage: nt_window::hardware::Stage) -> nt_window::hardware::Selected {
    match stage { nt_window::hardware::Stage::Prepared(value) => *value, other => panic!("missing view: {other:?}") }
}
