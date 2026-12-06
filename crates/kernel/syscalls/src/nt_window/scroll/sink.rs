//! Concrete SetScrollInfo side-effect sink.
//!
//! This is the executable bridge between canonical scroll policy, native
//! frame recalculation and Mc's nonclient raster adapter. The function
//! pointers are integration seams for those existing owners, not alternate
//! state or generic syscall policy.

use alloc::sync::Arc;

use super::super::{position, GUI};
use ipc::win32_window::{ScrollState, WindowId};
use crate::nt_wine_window::position::Request;

const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_FRAMECHANGED: u32 = 0x0020;

pub(crate) type NonclientRepaint = fn(hwnd: u64, bar: i32, state: ScrollState, interior: bool) -> bool;
pub(crate) type ScrollSend = fn(hwnd: u64, message: u32, wparam: u64, lparam: u64) -> Option<u64>;

pub(crate) struct ScrollSink {
    repaint: NonclientRepaint,
    send: ScrollSend,
}

impl ScrollSink {
    pub(crate) const fn new(repaint: NonclientRepaint, send: ScrollSend) -> Self { Self { repaint, send } }

    fn current_entry(hwnd: u64) -> Option<(Arc<sched::thread_group::ThreadGroup>, u64, WindowId)> {
        let current = sched::live::current()?;
        if !current.is_nt_personality() { return None; }
        let window = u32::try_from(hwnd).ok().and_then(WindowId::from_raw)?;
        Some((Arc::clone(&current.thread_group), current.tid as u64, window))
    }

    fn mutate_visibility(&mut self, hwnd: u64, bar: i32, visible: bool) -> bool {
        let Some((group, tid, window)) = Self::current_entry(hwnd) else { return false; };
        let mut entries = GUI.lock();
        let Some(entry) = entries.iter_mut().find(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group))) else { return false; };
        let _ = tid;
        let value = entry.windows.lock().set_scrollbar_style(window, bar, visible).is_ok();
        value
    }

    fn state(&self, hwnd: u64, bar: i32) -> Option<ScrollState> {
        let Some((group, _, window)) = Self::current_entry(hwnd) else { return None; };
        let entries = GUI.lock();
        let entry = entries.iter().find(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))?;
        let value = entry.windows.lock().owned_scroll_state(window, bar).ok();
        value
    }

    /// The frame change runs to completion: the position transaction and its
    /// window-procedure calls finish before this returns. # C: as `position_apply_for_current`
    fn frame_changed(&mut self, hwnd: u64) -> bool {
        let Some(context) = position::position_context_for_current(hwnd) else { return false; };
        let request = Request { hwnd, rect: context.rect, order: None, visible: None,
            flags: SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED };
        position::position_apply_for_current(request) == 1
    }
}

/// Construct the production sink with Mc's canonical nonclient raster path;
/// the message sender stays the caller's seam. # C: O(1)
pub(crate) fn production(send: ScrollSend) -> ScrollSink {
    ScrollSink::new(crate::nt_gdi::repaint_nonclient_scroll_for_current, send)
}

impl super::ScrollActionSink for ScrollSink {
    fn show_scrollbar(&mut self, hwnd: u64, bar: i32) -> bool { self.mutate_visibility(hwnd, bar, true) }
    fn hide_scrollbar(&mut self, hwnd: u64, bar: i32) -> bool { self.mutate_visibility(hwnd, bar, false) }
    fn enable_scroll_arrows(&mut self, _: u64, _: i32) -> bool { true }
    fn disable_scroll_arrows(&mut self, _: u64, _: i32) -> bool { true }
    fn frame_changed(&mut self, hwnd: u64, _: i32) -> bool { self.frame_changed(hwnd) }
    fn repaint_scrollbar(&mut self, hwnd: u64, bar: i32, interior: bool) -> bool {
        let Some(state) = self.state(hwnd, bar) else { return false; };
        (self.repaint)(hwnd, bar, state, interior)
    }
    fn send_scrollbar_message(&mut self, hwnd: u64, message: u32, wparam: u64, lparam: u64) -> Option<u64> {
        (self.send)(hwnd, message, wparam, lparam)
    }
}
