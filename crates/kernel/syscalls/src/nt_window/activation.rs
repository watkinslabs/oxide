//! The one activation owner: SetActiveWindow, WM_WINE_SETACTIVEWINDOW,
//! SetForegroundWindow, SetFocus, mouse activation, the show/hide handoff,
//! SetWindowPos activation and the display's focus each run `flow` on the
//! calling thread, sending every notification in order. The records are
//! `ipc::win32_window::WindowManager::{set_active, set_focus}` (one active and
//! one focus window per process: a process is one thread input here) and the
//! per-process foreground flag.
//!
//! Module manifest:
//! - this file — the foreground record rule.
//! - `flow.rs` — set_active_window / set_focus_window / SetFocus / set_foreground_window.
//! - `kernel.rs` — the live host and entry points (target-gated).
//! - `tests/activation.rs` — foreground record; `tests/activation_flow.rs` — the send sequences.

#[path = "activation/flow.rs"]
pub(crate) mod flow;

/// Make process `index` the foreground one (`None`: no process, the
/// desktop). `flags` are the processes' foreground flags in order.
/// # C: O(processes)
pub(crate) fn set_foreground<'a>(flags: impl Iterator<Item = &'a mut bool>, index: Option<usize>) {
    for (position, flag) in flags.enumerate() { *flag = Some(position) == index; }
}

#[cfg(target_os = "oxide-kernel")]
#[path = "activation/kernel.rs"]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::{activate_for_current, activate_other_window_for_current, display_focus_for_current, set_active_window_for_current,
    set_active_window_message_for_current, set_focus_for_current, set_foreground_window, set_foreground_internal};

#[cfg(test)]
#[path = "tests/activation.rs"]
mod tests;
#[cfg(test)]
#[path = "tests/activation_flow.rs"]
mod flow_tests;
