//! Window-manager internal messages: a message with the top bit set is never
//! handed to a window procedure. Whichever path would call the procedure hands
//! it to the owner of the work it names instead, on the window's own thread.
//!
//! Module manifest:
//! - this file  — message numbers, the owner each one selects, its answers.
//! - `kernel.rs` — the call into each owner (target-gated).
//! - `tests/internal_message.rs` — the selection and answer contract.

pub(crate) const WM_WINE_DESTROYWINDOW: u32 = 0x8000_0000;
pub(crate) const WM_WINE_SETWINDOWPOS: u32 = 0x8000_0001;
pub(crate) const WM_WINE_SHOWWINDOW: u32 = 0x8000_0002;
pub(crate) const WM_WINE_SETPARENT: u32 = 0x8000_0003;
pub(crate) const WM_WINE_SETWINDOWLONG: u32 = 0x8000_0004;
pub(crate) const WM_WINE_SETSTYLE: u32 = 0x8000_0005;
pub(crate) const WM_WINE_SETACTIVEWINDOW: u32 = 0x8000_0006;
pub(crate) const WM_WINE_KEYBOARD_LL_HOOK: u32 = 0x8000_0007;
pub(crate) const WM_WINE_MOUSE_LL_HOOK: u32 = 0x8000_0008;
pub(crate) const WM_WINE_IME_NOTIFY: u32 = 0x8000_0009;
pub(crate) const WM_WINE_WINDOW_STATE_CHANGED: u32 = 0x8000_000a;
pub(crate) const WM_WINE_UPDATEWINDOWSTATE: u32 = 0x8000_000b;
pub(crate) const WM_WINE_TRACKMOUSEEVENT: u32 = 0x8000_000c;
pub(crate) const WM_WINE_SETPIXELFORMAT: u32 = 0x8000_000d;
/// Range reserved for the display driver's own messages.
pub(crate) const WM_WINE_FIRST_DRIVER_MSG: u32 = 0x8000_1000;
/// The display driver's configure: geometry the compositor gave a window,
/// applied by the window's own thread. Carries a `WINDOWPOS` record.
pub(crate) const WM_WINE_DISPLAY_CONFIGURE: u32 = WM_WINE_FIRST_DRIVER_MSG;
/// The display driver's focus change: wParam 1 when the window gained the
/// display's focus, 0 when it lost it; run on the window's own thread.
pub(crate) const WM_WINE_DISPLAY_FOCUS: u32 = WM_WINE_FIRST_DRIVER_MSG + 1;
pub(crate) const WM_WINE_CLIPCURSOR: u32 = 0x8000_1ff0;
pub(crate) const WM_WINE_SETCURSOR: u32 = 0x8000_1ff1;
pub(crate) const WM_WINE_LAST_DRIVER_MSG: u32 = 0x8000_1fff;
pub(crate) const WM_IME_NOTIFY: u32 = 0x0282;
/// `WINDOWPOS` on the 64-bit client: two handles, four ints, the flags.
pub(crate) const WINDOWPOS_BYTES: usize = 40;
/// The low-level hook's `{ hook handle, lParam }` record.
pub(crate) const HOOK_EXTRA_BYTES: usize = 16;

/// The owner one internal message is handed to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Internal {
    Destroy,
    /// `lParam` is the sender's `WINDOWPOS`.
    SetWindowPos,
    /// The `WINDOWPOS` record is the compositor's geometry for the window.
    DisplayConfigure,
    Show { command: u32 },
    SetParent { parent: u64 },
    /// SetWindowLongPtr as a Unicode caller, the offset and width packed in wParam.
    SetWindowLong { offset: i32, width: usize },
    SetStyle { set: u32, clear: u32 },
    /// wParam names the window to activate, lParam the thread taking activation.
    SetActiveWindow { window: u64 },
    /// The display's focus gained (`focused`) or lost.
    DisplayFocus { focused: bool },
    /// `lParam` is the `{ hook handle, lParam }` record of a low-level hook.
    LowLevelHook,
    ImeNotify,
    TrackMouseEvent { flags: u32, hover: u32 },
    UpdateWindowState,
    /// Fixed answers: there is no host window system behind the display, so
    /// the work these carry to one has nowhere to go.
    Answer(u64),
}

/// Select the owner for one internal message. # C: O(1)
pub(crate) const fn classify(msg: u32, wparam: u64, lparam: u64) -> Internal {
    match msg {
        WM_WINE_DESTROYWINDOW => Internal::Destroy,
        WM_WINE_SETWINDOWPOS => Internal::SetWindowPos,
        WM_WINE_SHOWWINDOW => Internal::Show { command: wparam as u32 },
        WM_WINE_SETPARENT => Internal::SetParent { parent: wparam },
        WM_WINE_SETWINDOWLONG => Internal::SetWindowLong { offset: wparam as u16 as i16 as i32, width: (wparam as u32 >> 16) as usize },
        WM_WINE_SETSTYLE => Internal::SetStyle { set: wparam as u32, clear: lparam as u32 },
        WM_WINE_SETACTIVEWINDOW => Internal::SetActiveWindow { window: wparam },
        WM_WINE_KEYBOARD_LL_HOOK | WM_WINE_MOUSE_LL_HOOK => Internal::LowLevelHook,
        WM_WINE_IME_NOTIFY => Internal::ImeNotify,
        WM_WINE_TRACKMOUSEEVENT => Internal::TrackMouseEvent { flags: wparam as u32, hover: lparam as u32 },
        WM_WINE_UPDATEWINDOWSTATE => Internal::UpdateWindowState,
        // Pixel formats are held per device context; no window carries one
        // for this message to record, and its answer is 0.
        WM_WINE_SETPIXELFORMAT => Internal::Answer(0),
        WM_WINE_DISPLAY_CONFIGURE => Internal::DisplayConfigure,
        WM_WINE_DISPLAY_FOCUS => Internal::DisplayFocus { focused: wparam != 0 },
        // No host reports window-state changes; the message answers 0 once
        // there is nothing to apply.
        WM_WINE_WINDOW_STATE_CHANGED => Internal::Answer(0),
        // The cursor clip is enforced by the cursor owner itself; with no host
        // pointer grab to update, the update succeeds.
        WM_WINE_CLIPCURSOR => Internal::Answer(1),
        // A cursor change is never queued as an ordinary message.
        WM_WINE_SETCURSOR => Internal::Answer(0),
        // The display's other driver messages have no work behind them.
        WM_WINE_FIRST_DRIVER_MSG..=WM_WINE_LAST_DRIVER_MSG => Internal::Answer(0),
        // An unknown internal message answers 0.
        _ => Internal::Answer(0),
    }
}

/// Largest offset magnitude a forwarded SetWindowLong carries: wParam holds
/// it in a signed 16-bit half.
pub(crate) const FORWARDED_LONG_OFFSET_MAX: i32 = 32767;

/// wParam of the `WM_WINE_SETWINDOWLONG` that forwards SetWindowLong on
/// another process's window to that window's thread: the offset in the low
/// half, the width in the high half. `None` is an offset that does not fit,
/// refused as an invalid index. # C: O(1)
pub(crate) const fn set_window_long_wparam(offset: i32, width: usize) -> Option<u64> {
    if offset > FORWARDED_LONG_OFFSET_MAX || offset < -FORWARDED_LONG_OFFSET_MAX { return None; }
    Some((offset as u16 as u64) | ((width as u64 & 0xffff) << 16))
}

/// The work the desktop window refuses: it is never shown, moved, reparented
/// or restyled through an internal message. # C: O(1)
pub(crate) const fn desktop_refuses(kind: Internal) -> bool {
    matches!(kind, Internal::SetWindowPos | Internal::Show { .. } | Internal::SetParent { .. } | Internal::SetStyle { .. })
}

/// WM_IME_NOTIFY goes to the default IME window, unless there is none or it is
/// the window's own parent. # C: O(1)
pub(crate) const fn ime_notify_target(ime_window: u64, parent: u64) -> Option<u64> {
    if ime_window == 0 || ime_window == parent { None } else { Some(ime_window) }
}

/// Decode a `WINDOWPOS` into the position owner's argument order:
/// `[hwnd, insert_after, x, y, cx, cy, flags]`. # C: O(1)
pub(crate) fn windowpos_args(bytes: &[u8; WINDOWPOS_BYTES]) -> [u64; 7] {
    let quad = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"));
    let word = |at: usize| u64::from(u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes")));
    [quad(0), quad(8), word(16), word(20), word(24), word(28), word(32)]
}

/// Encode the position owner's arguments as the `WINDOWPOS` record a
/// cross-thread WM_WINE_SETWINDOWPOS carries; `windowpos_args` inverts it.
/// # C: O(1)
pub(crate) fn windowpos_bytes(args: &[u64; 7]) -> [u8; WINDOWPOS_BYTES] {
    let mut bytes = [0u8; WINDOWPOS_BYTES];
    bytes[..8].copy_from_slice(&args[0].to_le_bytes());
    bytes[8..16].copy_from_slice(&args[1].to_le_bytes());
    for (index, at) in [16, 20, 24, 28, 32].into_iter().enumerate() { bytes[at..at + 4].copy_from_slice(&(args[index + 2] as u32).to_le_bytes()); }
    bytes
}

/// Decode the low-level hook record: the hook handle and the lParam it is
/// called with. # C: O(1)
pub(crate) fn hook_extra(bytes: &[u8; HOOK_EXTRA_BYTES]) -> (u64, u64) {
    (u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes")), u64::from_le_bytes(bytes[8..].try_into().expect("eight bytes")))
}

#[cfg(target_os = "oxide-kernel")]
#[path = "internal_message/kernel.rs"]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::{handle, ime_target_for_current};

#[cfg(test)]
#[path = "tests/internal_message.rs"]
mod tests;
