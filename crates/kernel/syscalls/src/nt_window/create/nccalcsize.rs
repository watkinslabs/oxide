//! The nonclient size calculation one window runs while it is being created.
//! The reference sends it between `WM_NCCREATE` and `WM_CREATE`, with the
//! window's own rectangle, and adopts the reply as the client rectangle: that
//! is where a menu bar takes its band off the top of the client area.
use super::super::*;
use super::super::winproc::{call_window_proc, CallKind, LParam};
use ipc::win32_window::{nonclient_create, WindowId, WindowRect};

/// `WM_NCCALCSIZE` computing a client rectangle from scratch carries FALSE and
/// a bare rectangle, not the three-rectangle parameter block a reposition uses.
const NCCALCSIZE_CREATE_WPARAM: u64 = 0;
const WM_NCCALCSIZE: u32 = 0x0083;
const RECT_BYTES: usize = 16;

fn encode(rect: WindowRect) -> [u8; RECT_BYTES] {
    let mut out = [0u8; RECT_BYTES];
    for (index, value) in [rect.left, rect.top, rect.right, rect.bottom].iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    out
}

fn decode(bytes: [u8; RECT_BYTES]) -> WindowRect {
    let value = |index: usize| i32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
    WindowRect { left: value(0), top: value(1), right: value(2), bottom: value(3) }
}

/// The window rectangle of one of the calling process's windows. # C: O(processes + windows)
fn window_rect_for_current(hwnd: u64) -> Option<WindowRect> {
    let cur = sched::live::current()?;
    let window = WindowId::from_raw(u32::try_from(hwnd).ok()?)?;
    let entries = GUI.lock();
    let value = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?.windows.lock().rect(window);
    value
}

/// Send the creation-time calculation and adopt its reply as the client
/// rectangle. A window that runs none keeps a client area equal to its
/// window rectangle. # C: O(processes + windows) plus the procedure; # Sleeps: yes
pub(super) fn run(hwnd: u64, wndproc: u64) {
    link(hwnd);
    let Some(window) = window_rect_for_current(hwnd) else { return; };
    let Some(handed) = nonclient_create::creation_nccalcsize(wndproc, window) else { return; };
    let mut record = encode(handed);
    let _ = call_window_proc(hwnd, WM_NCCALCSIZE, NCCALCSIZE_CREATE_WPARAM, LParam::Kernel(&mut record), CallKind::SENT);
    // The procedure may have moved the window meanwhile; the reply's insets
    // apply to the rectangle it has now.
    let Some(current) = window_rect_for_current(hwnd) else { return; };
    let client = nonclient_create::creation_client_rect(handed, current, decode(record));
    let Some(cur) = sched::live::current() else { return; };
    let Some(id) = u32::try_from(hwnd).ok().and_then(WindowId::from_raw) else { return; };
    let mut entries = GUI.lock();
    let Some(entry) = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))) else { return; };
    let _ = entry.windows.lock().set_client_rect(id, client);
}

/// The creation-time z-order: a child goes below its siblings, so its
/// parent's children walk in creation order. The reference places it in the
/// same position pass as this calculation. # C: O(processes + windows^2)
fn link(hwnd: u64) {
    let Some(cur) = sched::live::current() else { return; };
    let Some(id) = u32::try_from(hwnd).ok().and_then(WindowId::from_raw) else { return; };
    let mut entries = GUI.lock();
    let Some(entry) = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))) else { return; };
    let _ = entry.windows.lock().link_created(id);
}
