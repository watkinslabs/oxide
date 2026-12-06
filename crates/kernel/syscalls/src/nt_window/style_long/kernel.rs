//! Live host: the procedure calls on the window's own thread, the commit
//! under the GUI lock, the parent-slot branch, and another thread's window
//! handed to that thread. No GUI lock is held across a call or a send.
use super::*;
use crate::nt_window::{bridge, desktop, send, set_parent_for_current, valid_window, GUI};
use crate::nt_window::internal_message::WM_WINE_SETWINDOWLONG;
use crate::nt_window::winproc::{call_window_proc, CallKind, LParam};
use crate::nt_window::winproc::uapi::{STYLESTRUCT_BYTES, WM_STYLECHANGED, WM_STYLECHANGING};
use alloc::sync::Arc;
use ipc::win32_window::{WindowError, WindowId, WindowManager};

const _: () = assert!(STYLESTRUCT_BYTES == STYLE_RECORD_BYTES);

struct Snapshot { owner_tid: u64, window: Window }

fn with_state<T>(f: impl FnOnce(&mut WindowManager) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let value = Some(f(&mut entry.windows.lock()));
    value
}

fn snapshot(window: WindowId) -> Option<Snapshot> {
    with_state(|state| state.get(window).map(|record| Snapshot { owner_tid: record.owner_tid,
        window: Window { style: record.style, ex_style: record.ex_style, top_level: record.parent.is_none() && !record.message_only } })).flatten()
}

struct Live { hwnd: u64, window: WindowId }

impl Host for Live {
    fn window(&mut self) -> Option<Window> { snapshot(self.window).map(|snap| snap.window) }
    fn send(&mut self, phase: Phase, wparam: u64, record: &mut [u8; STYLE_RECORD_BYTES]) {
        let msg = match phase { Phase::Changing => WM_STYLECHANGING, Phase::Changed => WM_STYLECHANGED };
        let _ = call_window_proc(self.hwnd, msg, wparam, LParam::Kernel(record), CallKind::SENT);
    }
    fn commit(&mut self, ex: bool, value: u32) -> Option<u32> { with_state(|state| state.commit_style_long(self.window, ex, value).ok()).flatten() }
    fn republish(&mut self) { let _ = bridge::publish_opacity_current(self.hwnd); let _ = bridge::publish_visibility_current(self.hwnd); }
}

fn owner_error(error: WindowError) -> LongPtrError {
    if error == WindowError::NoSuchWindow { LongPtrError::InvalidWindow } else { LongPtrError::InvalidParameter }
}

/// One claimed SetWindowLong, answering the previous value.
/// # C: O(processes + windows²) plus two procedure calls; # Sleeps: yes
/// # Ctx: NT syscall work fn, no GUI lock held
pub(crate) fn set_for_current(hwnd: u64, offset: i32, width: usize, value: u64) -> Result<u64, LongPtrError> {
    // Nothing on the desktop window changes, except from the desktop process
    // whose window it is (`31fl§6`), which subclasses it.
    if desktop::resolve_for_current().is_some_and(|desktop| u64::from(desktop) == hwnd)
        && !valid_window(hwnd).is_some_and(|window| crate::nt_window::access::with_state(|state| state.get(window).is_some()).unwrap_or(false)) {
        return Err(LongPtrError::AccessDenied);
    }
    let cur = sched::live::current().filter(|task| task.is_nt_personality()).ok_or(LongPtrError::InvalidWindow)?;
    let window = valid_window(hwnd).ok_or(LongPtrError::InvalidWindow)?;
    let snap = snapshot(window).ok_or(LongPtrError::InvalidWindow)?;
    if offset == GWLP_HWNDPARENT {
        if !snap.window.top_level { return set_parent_for_current(hwnd, value).map_err(owner_error); }
        let owner = if value == 0 { None } else { Some(valid_window(value).ok_or(LongPtrError::InvalidWindow)?) };
        let previous = with_state(|state| state.set_window_owner(window, owner)).ok_or(LongPtrError::InvalidWindow)?.map_err(owner_error)?;
        return Ok(previous.map_or(0, |owner| owner.raw() as u64));
    }
    // The style records travel to the procedure as kernel-built records, which
    // only a call on the window's own thread carries: another thread's window
    // takes the whole transaction there.
    if snap.owner_tid != cur.tid as u64 {
        let wparam = u64::from(offset as u16) | ((width as u64) << 16);
        return send::send_current(hwnd, WM_WINE_SETWINDOWLONG, wparam, value).map_err(|_| LongPtrError::InvalidWindow);
    }
    set_style(&mut Live { hwnd, window }, offset, value as u32)
}
