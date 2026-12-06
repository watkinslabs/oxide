//! Active keyboard layout of the calling thread, the layout object a handle
//! selects, and the dead-key accent the thread's translations hold. A thread
//! that activated no layout types with the display's layout in effect.
use alloc::{sync::Arc, vec::Vec};
use ipc::win32_window::kbd_layout::{registry::resolve, KbdLayout, Layouts};
use ipc::win32_window::{locale_layout, LayoutError, DEFAULT_LOCALE};
use super::super::owner::{current_tid, with_state, with_state_mut};

/// The layouts of the display serving the caller's desktop. Read before, never
/// under, the GUI lock. # C: O(N_bindings + N_layouts)
fn display() -> Option<Layouts> { crate::nt_compositor::keyboard_layouts_current() }

/// # C: O(1)
fn display_default(display: Option<&Layouts>) -> u64 { display.map_or(locale_layout(DEFAULT_LOCALE), Layouts::active) }

/// # C: O(N_nt_processes + N_layouts)
pub(crate) fn keyboard_layout_for_current(thread_id: u32) -> u64 {
    let Some(tid) = current_tid() else { return 0; };
    let tid = if thread_id == 0 { tid } else { crate::nt_window::client_ids::kernel_tid(u64::from(thread_id)) };
    let default = display_default(display().as_ref());
    with_state(|state| state.keyboard_layout_or(tid, default)).unwrap_or(0)
}

/// # C: O(N_nt_processes + N_layouts + N_windows)
pub(crate) fn activate_keyboard_layout_for_current(layout: u64) -> Result<u64, LayoutError> {
    let tid = current_tid().ok_or(LayoutError::NotImplemented)?;
    let default = display_default(display().as_ref());
    with_state_mut(|state| state.activate_keyboard_layout_or(tid, layout, default)).unwrap_or(Err(LayoutError::NotImplemented))
}

/// # C: O(N_nt_processes + N_layouts)
pub(crate) fn keyboard_layout_list_for_current() -> Vec<u64> {
    let handles = display().map(|layouts| layouts.handles()).unwrap_or_default();
    with_state(|state| state.keyboard_layout_list_with(&handles)).unwrap_or_default()
}

/// The layout one handle selects; zero names the calling thread's own.
/// # C: O(N_nt_processes + N_layouts), or O(SCAN_TABLE) for the US layout
pub(crate) fn keyboard_layout_object_for_current(hkl: u64) -> Arc<KbdLayout> {
    let display = display();
    let hkl = if hkl != 0 { hkl } else {
        let default = display_default(display.as_ref());
        current_tid().and_then(|tid| with_state(|state| state.keyboard_layout_or(tid, default))).unwrap_or(default)
    };
    resolve(display.as_ref(), hkl)
}

/// The accent the calling thread's last dead key left held, released to the
/// caller, who puts back what it leaves held (`hold_accent_for_current`).
/// # C: O(N_nt_processes + N_held)
pub(crate) fn take_held_accent_for_current() -> u16 {
    let Some(tid) = current_tid() else { return 0; };
    with_state_mut(|state| state.take_held_accent(tid)).unwrap_or(0)
}

/// # C: O(N_nt_processes + N_held)
pub(crate) fn hold_accent_for_current(accent: u16) {
    let Some(tid) = current_tid() else { return; };
    let _ = with_state_mut(|state| state.hold_accent(tid, accent));
}

/// Message-time key state of the calling thread, which the character
/// translation reads. # C: O(N_nt_processes + N_queues)
#[allow(dead_code)] // KI-0673
pub(crate) fn keyboard_state_snapshot_for_current() -> Option<[u8; 256]> {
    let tid = current_tid()?;
    with_state(|state| state.keyboard_state(tid))
}
