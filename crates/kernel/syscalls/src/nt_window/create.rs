//! Window creation (`31fd`): the reference creation sequence, straight-line on
//! the synchronous window-procedure call. The window record exists; this runs
//! WM_NCCREATE, the nonclient calculation, WM_CREATE, the creation-time size
//! messages, the parent's WM_PARENTNOTIFY and the initial show, and answers the HWND or the convention's
//! failure after the rejected window is destroyed.
//!
//! Module manifest: `create/nccalcsize.rs` — the creation-time `WM_NCCALCSIZE`.

use super::*;
use super::winproc::{self, call_window_proc, CallKind, LParam};
use super::winproc::cbt::{CbtParam, HCBT_CREATEWND};
use ipc::win32_window::Lifetime;
use super::create_lifecycle::{after_create, after_nc_create, create_record, CreateTransition};

#[path = "create/nccalcsize.rs"]
mod nccalcsize;

const WM_NCCREATE: u32 = 0x0081;
const WM_CREATE: u32 = 0x0001;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_MINIMIZE: u32 = 0x2000_0000;
const WS_MAXIMIZE: u32 = 0x0100_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_POPUP: u32 = 0x8000_0000;
const SW_SHOWMINIMIZED: u32 = 2;
const SW_SHOW: u32 = 5;

/// Name a create rejection that would otherwise return NULL in silence. An
/// application whose main window is NULL exits at once, so an unnamed
/// rejection here is indistinguishable from a crash.
fn reject(reason: &'static [u8], hwnd: u64, detail: u64) {
    klog::write_raw(b"[WINDOWS-WINDOW-CREATE-FAIL] stage=lifecycle reason=");
    klog::write_raw(reason);
    klog::write_raw(b" hwnd=");
    klog::write_hex_u64(hwnd);
    klog::write_raw(b" detail=");
    klog::write_hex_u64(detail);
    klog::write_raw(b"\n");
}

/// The window's procedure word, when it is the calling thread's.
/// # C: O(processes + windows)
fn owned_wndproc(hwnd: u64) -> Result<u64, &'static [u8]> {
    let cur = sched::live::current().ok_or(&b"caller"[..])?;
    let window = valid_window(hwnd).ok_or(&b"bad-window-id"[..])?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))).ok_or(&b"no-gui-entry"[..])?;
    let record = entry.windows.lock().get(window).ok_or(&b"no-window-record"[..])?;
    if record.owner_tid != cur.tid as u64 { return Err(b"foreign-owner"); }
    Ok(record.wndproc)
}

/// Run one closure on the calling process's window manager. # C: O(processes)
fn with_state<T>(f: impl FnOnce(&mut ipc::win32_window::WindowManager) -> T) -> Option<T> {
    let cur = sched::live::current()?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let value = Some(f(&mut entry.windows.lock()));
    value
}

/// Whether `hwnd` is still a window; a procedure may destroy it. # C: O(processes + windows)
fn alive(hwnd: u64) -> bool {
    valid_window(hwnd).is_some_and(|window| with_state(|state| state.get(window).is_some()).unwrap_or(false))
}

/// The `WM_SIZE`/`WM_MOVE` pair, sent, with the window's client geometry.
/// # C: O(processes + windows) plus the two procedure calls; # Sleeps: yes
pub(super) fn send_size_messages(hwnd: u64) {
    let Some(window) = valid_window(hwnd) else { return; };
    let Some(Some(sizes)) = with_state(|state| state.size_messages(window)) else { return; };
    let _ = send::send_for_current(hwnd, ipc::win32_window::WM_SIZE, sizes.size_wparam, sizes.size_lparam as u64);
    let _ = send::send_for_current(hwnd, ipc::win32_window::WM_MOVE, 0, sizes.move_lparam as u64);
}

/// Record the requested rectangle as the normal placement and clamp a
/// sizable or overlapped window to its tracking limits.
/// # C: O(processes + windows) plus WM_GETMINMAXINFO; # Sleeps: yes
fn size_to_min_max(hwnd: u64, params: CreateStructArgs) {
    let Some(window) = valid_window(hwnd) else { return; };
    let (x, y) = (params.x, params.y);
    let requested = ipc::win32_window::WindowRect { left: x, top: y, right: x.saturating_add(params.cx), bottom: y.saturating_add(params.cy) };
    let _ = with_state(|state| state.placement(window).map(|mut p| { p.normal = requested; state.set_placement(window, p) }));
    let style = params.style as u32;
    if style & WS_THICKFRAME == 0 && style & (WS_POPUP | WS_CHILD) != 0 { return; }
    let Some(info) = super::show_window::min_max_info_for_current(hwnd) else { return; };
    let (cx, cy) = super::show_window::minmax::clamp_track((params.cx, params.cy), &info, false);
    let rect = ipc::win32_window::WindowRect { left: x, top: y, right: x.saturating_add(cx.max(0)), bottom: y.saturating_add(cy.max(0)) };
    let _ = with_state(|state| state.set_rect(window, rect));
}

/// Create `hwnd`'s window: the reference sequence on an existing record.
/// Answers the HWND, or `convention`'s failure once a rejected window is
/// destroyed (`WM_NCDESTROY` included).
/// # C: O(processes + windows) plus the procedure calls; # Sleeps: yes
/// # Ctx: NT syscall work fn, no GUI lock held
pub(crate) fn create_window_for_current(hwnd: u64, params: CreateStructArgs, convention: CreateReturnConvention, show: u32) -> u64 {
    let failure = convention.failure(STATUS_INVALID_PARAMETER);
    if !sched::live::current().is_some_and(|cur| cur.is_nt_personality()) || hwnd == 0 || hwnd > u32::MAX as u64 {
        reject(b"caller", hwnd, 0);
        return failure;
    }
    let wndproc = match owned_wndproc(hwnd) { Ok(wndproc) => wndproc, Err(reason) => { reject(reason, hwnd, 0); return failure; } };
    // A class registered without a window procedure has nothing to run the
    // creation messages on, so the window can never be completed.
    if wndproc == 0 { reject(b"no-wndproc", hwnd, 0); destroy::abandon_for_current(hwnd); return failure; }
    // The CBT hook sees the window before any message; its veto frees the
    // handle without one.
    // `lpszClass` is the caller's atom, or the class's own base name.
    let base_name = crate::nt_window::window_class_name_for_current(hwnd);
    let mut create_struct = create_record(params, base_name.as_deref(), winproc::KERNEL_LPARAM);
    if winproc::call_cbt(HCBT_CREATEWND, hwnd, CbtParam::Create(&mut create_struct)) {
        reject(b"cbt-veto", hwnd, 0);
        if let Some(window) = valid_window(hwnd) { destroy::discard_for_current(window); }
        return failure;
    }
    // The placement's normal rectangle starts as the requested one; a sizable
    // or overlapped window's size is clamped to its WM_GETMINMAXINFO tracking
    // limits, the first message it receives.
    size_to_min_max(hwnd, params);
    if !alive(hwnd) { return failure; }
    // A parentless desktop-class window becomes its desktop's window when the
    // desktop has none (`31fl§6`); it is then never shown by the host display.
    let _ = super::desktop::adopt_for_current(hwnd);
    // The display window exists before WM_NCCREATE: the application can paint
    // from inside either creation message.
    if let Err(error) = bridge::publish_create_current(hwnd, params.style as u32 & WS_VISIBLE != 0) {
        // A window that cannot be published is a NULL CreateWindowEx, and an
        // application whose main window is NULL exits immediately; the
        // transport reason is the difference between that exit and a silent one.
        klog::write_raw(b"[WINDOWS-WINDOW-CREATE-FAIL] stage=publish hwnd=");
        klog::write_hex_u64(hwnd);
        klog::write_raw(b" transport=");
        klog::write_hex_u64(error as u64);
        klog::write_raw(b"\n");
        destroy::abandon_for_current(hwnd);
        return failure;
    }
    let window = valid_window(hwnd).expect("checked handle");
    // An overlapped window is told its size by its first show, every other
    // window by creation itself.
    let need_size = with_state(|state| state.mark_need_size(window)).unwrap_or(false);
    let nc_create = call_window_proc(hwnd, WM_NCCREATE, 0, LParam::Kernel(&mut create_struct), CallKind::SENT);
    if after_nc_create(nc_create) == CreateTransition::Reject || !alive(hwnd) {
        // The application's own procedure refused the window; the
        // CREATESTRUCT it was handed is the thing to look at.
        klog::write_raw(b"[WINDOWS-WNDPROC-NCCREATE-REJECT] hwnd=");
        klog::write_hex_u64(hwnd);
        klog::write_raw(b" result=");
        klog::write_hex_u64(nc_create);
        klog::write_raw(b" style=");
        klog::write_hex_u64(params.style as u32 as u64);
        klog::write_raw(b" exstyle=");
        klog::write_hex_u64(params.ex_style as u64);
        klog::write_raw(b" class=");
        klog::write_hex_u64(params.class);
        klog::write_raw(b" cx=");
        klog::write_hex_u64(params.cx as u32 as u64);
        klog::write_raw(b" cy=");
        klog::write_hex_u64(params.cy as u32 as u64);
        klog::write_raw(b"\n");
        destroy::abandon_for_current(hwnd);
        return failure;
    }
    // The client area is computed between WM_NCCREATE and WM_CREATE: that is
    // where a menu bar takes its band off the top of the client area.
    nccalcsize::run(hwnd, wndproc);
    let created = call_window_proc(hwnd, WM_CREATE, 0, LParam::Kernel(&mut create_struct), CallKind::SENT);
    if after_create(created) == CreateTransition::Reject || !alive(hwnd) {
        reject(b"wm-create", hwnd, created);
        destroy::abandon_for_current(hwnd);
        return failure;
    }
    if !need_size { send_size_messages(hwnd); }
    if !alive(hwnd) { return failure; }
    // A window created minimized or maximized enters that state now.
    super::show_window::create_min_max_for_current(hwnd);
    if !alive(hwnd) { return failure; }
    // A child's parent hears of it once it is positioned and before it is
    // shown; the parent's procedure may destroy it.
    super::parent_notify::notify_for_current(window, Lifetime::Create);
    if !alive(hwnd) { return failure; }
    // A window whose parent is the desktop then posts the desktop window.
    super::parent_notify::notify_desktop_for_current(window);
    let style = params.style as u32;
    if style & WS_VISIBLE != 0 {
        let show = if style & WS_MAXIMIZE != 0 { SW_SHOW } else if style & WS_MINIMIZE != 0 { SW_SHOWMINIMIZED } else { show };
        let _ = super::show_window::show_for_current(hwnd, show);
        if !alive(hwnd) { return failure; }
    }
    crate::nt_milestone::window_create();
    hwnd
}
