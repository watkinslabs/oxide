//! How a visible window is hidden before its destruction proceeds: a child
//! is hidden as `ShowWindow(SW_HIDE)` would, so it hears `WM_SHOWWINDOW`; any
//! other window through a hiding position change, which sends no
//! `WM_SHOWWINDOW`. A window already hidden is left alone.
use super::styles::{WS_CHILD, WS_VISIBLE};

/// `ShowWindow` command that hides.
pub const SW_HIDE: u32 = 0;
/// `SetWindowPos` flags of the hiding position change: no move, size, Z-order
/// change or activation.
pub const DESTROY_HIDE_SWP: u32 = 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0080;

/// The hiding step one window's destruction takes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DestroyHide {
    /// Not visible: nothing to hide.
    None,
    /// A child: `ShowWindow(SW_HIDE)`.
    Show(u32),
    /// Any other window: `SetWindowPos` with these flags.
    Position(u32),
}

/// The step for a window of `style`. # C: O(1)
pub const fn destroy_hide(style: u32) -> DestroyHide {
    if style & WS_VISIBLE == 0 { DestroyHide::None }
    else if style & WS_CHILD != 0 { DestroyHide::Show(SW_HIDE) }
    else { DestroyHide::Position(DESTROY_HIDE_SWP) }
}

#[cfg(test)]
#[path = "tests/destroy_hide.rs"]
mod tests;
