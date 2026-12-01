//! The one activation owner (`set_active_window`): SetActiveWindow,
//! WM_WINE_SETACTIVEWINDOW, SetForegroundWindow, SetFocus's activation of its
//! top window, mouse activation, the show/hide handoff, SetWindowPos
//! activation and the display's focus each change the active window and the
//! foreground process through here. The record edit and its activation
//! notifications are `ipc::win32_window::WindowManager::activate`.
//!
//! Module manifest:
//! - this file — SetActiveWindow admission, the foreground rule, SetFocus's top window.
//! - `kernel.rs` — the live entry points under the GUI lock (target-gated).
//! - `tests/activation.rs` — admission, foreground and top-window contract.
use ipc::win32_window::{WindowError, WindowId, WindowManager};
use ipc::win32_window::styles::{WS_CHILD, WS_POPUP};

pub(crate) const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;

/// What one SetActiveWindow does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Admit {
    /// A pure child is never activated: the call answers the active window.
    Answer(u64),
    /// Activate the window, or (`None`) deactivate the active one.
    Activate(Option<u64>),
}

/// SetActiveWindow admission for `hwnd`, whose style is `None` when it names
/// no window; `active` is the current active window. Err carries the Win32
/// error. # C: O(1)
pub(crate) const fn admit(hwnd: u64, style: Option<u32>, active: u64) -> Result<Admit, u32> {
    if hwnd == 0 { return Ok(Admit::Activate(None)); }
    let Some(style) = style else { return Err(ERROR_INVALID_WINDOW_HANDLE); };
    if style & (WS_POPUP | WS_CHILD) == WS_CHILD { return Ok(Admit::Answer(active)); }
    Ok(Admit::Activate(Some(hwnd)))
}

/// A process is the foreground process exactly while it holds an active
/// window; taking one takes the foreground from every other process.
/// `flags` are the processes' foreground flags in order. # C: O(processes)
pub(crate) fn foreground<'a>(flags: impl Iterator<Item = &'a mut bool>, index: usize, holds_active: bool) {
    for (position, flag) in flags.enumerate() {
        if position == index { *flag = holds_active; } else if holds_active { *flag = false; }
    }
}

/// The window SetFocus activates before taking the focus: `window`, or the
/// first ancestor of a child chain that is not itself a pure child.
/// # C: O(depth)
pub(crate) fn focus_top(state: &WindowManager, window: WindowId) -> Option<WindowId> {
    let mut top = window;
    loop {
        let record = state.get(top)?;
        if record.style & WS_CHILD == 0 { return Some(top); }
        match record.parent { Some(parent) => top = parent, None => return (record.style & WS_POPUP != 0).then_some(top) }
    }
}

/// SetFocus's activation: the window's top becomes active first unless it is
/// already. Answers whether the focus may follow. # C: O(windows² + notifications)
pub(crate) fn activate_focus_top(state: &mut WindowManager, window: WindowId) -> Result<bool, WindowError> {
    let Some(top) = focus_top(state, window) else { return Ok(false); };
    if state.active_window() != Some(top) { state.activate(top, true, false)?; }
    Ok(state.active_window() == Some(top))
}

#[cfg(target_os = "oxide-kernel")]
#[path = "activation/kernel.rs"]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::{activate_for_current, set_active_window_for_current, set_foreground_window, sync_current};
#[cfg(target_os = "oxide-kernel")]
pub(in crate::nt_window) use kernel::sync_locked;

#[cfg(test)]
#[path = "tests/activation.rs"]
mod tests;
