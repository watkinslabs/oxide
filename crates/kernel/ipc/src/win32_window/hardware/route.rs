//! Which retrieval-time processing one hardware-origin queue entry takes.
//!
//! Every entry the hardware scan selects must leave through exactly one of
//! these routes. An entry the stage declines is never handed over and never
//! retired, and the scan selects it again on every retrieval: every hardware
//! entry queued behind it — later pointer messages, keys, raw records — is
//! then unreachable.
use super::uapi::{is_keyboard_message, is_mouse_message};
use super::super::queue_status::{hardware_bit, QS_RAWINPUT};

/// The processing one selected hardware entry takes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    /// Generic-key collapse and the removal-time extra messages.
    Keyboard,
    /// Hit test, renumbering, double click and the activation ladder.
    Mouse,
    /// A raw record (`WM_INPUT`, `WM_INPUT_DEVICE_CHANGE`): handed over as
    /// queued; its retrieval leaves the record for the raw-data query.
    Raw,
}

/// Route of one selected hardware entry, from the class its message number
/// queues under. Absent only for a number no hardware class owns.
/// # C: O(1)
pub const fn route(message: u32) -> Option<Route> {
    if hardware_bit(message) == QS_RAWINPUT { return Some(Route::Raw); }
    if is_keyboard_message(message) { return Some(Route::Keyboard); }
    if is_mouse_message(message) { return Some(Route::Mouse); }
    None
}
