//! Lifetime `WM_PARENTNOTIFY`: whom a window's creation or destruction tells.
//! An effective child that has not declined the notification tells its
//! immediate parent once, `wParam` `MAKEWPARAM(event, GWLP_ID)` and `lParam`
//! the child; no further ancestor hears it.
use super::{WindowId, WindowManager, WM_CREATE, WM_DESTROY};
use super::control::is_effective_child;
use super::styles::WS_EX_NOPARENTNOTIFY;

/// Low-word mask `MAKEWPARAM` keeps of each half.
const WORD_MASK: u64 = 0xffff;
/// Bit offset of `MAKEWPARAM`'s high word.
const HIWORD_SHIFT: u32 = 16;

/// The two lifetime ends that notify.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lifetime { Create, Destroy }

impl Lifetime {
    /// The event word the notification carries. # C: O(1)
    pub const fn message(self) -> u32 { match self { Self::Create => WM_CREATE, Self::Destroy => WM_DESTROY } }
}

/// One lifetime `WM_PARENTNOTIFY`, sent synchronously to `parent`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParentNotify { pub parent: WindowId, pub wparam: u64, pub lparam: u64 }

/// `MAKEWPARAM(low, high)`: two words, zero-extended. # C: O(1)
pub const fn make_wparam(low: u32, high: u64) -> u64 { (low as u64 & WORD_MASK) | ((high & WORD_MASK) << HIWORD_SHIFT) }

impl WindowManager {
    /// The notification `window`'s `event` owes, read from its current
    /// styles, parent and identifier at the moment it is due; `None` for a
    /// top-level window, a popup, a declined notification or no window.
    /// # C: O(N_windows)
    pub fn parent_notify(&self, window: WindowId, event: Lifetime) -> Option<ParentNotify> {
        let record = self.get(window)?;
        if !is_effective_child(record.style) || record.ex_style & WS_EX_NOPARENTNOTIFY != 0 { return None; }
        Some(ParentNotify { parent: record.parent?, wparam: make_wparam(event.message(), record.id_menu), lparam: u64::from(window.raw()) })
    }

    /// The `WM_PARENTNOTIFY` a window whose parent is the desktop window
    /// posts that desktop window at `event`: `wParam` the bare event, `lParam`
    /// the window, whatever its styles. `None` for a child, a message-only
    /// window, the desktop's own window or no window.
    /// # C: O(N_windows)
    pub fn desktop_notify(&self, window: WindowId, event: Lifetime) -> Option<(u64, i64)> {
        let record = self.get(window)?;
        if record.parent.is_some() || record.message_only || record.desktop_root { return None; }
        Some((u64::from(event.message()), i64::from(window.raw())))
    }
}

#[cfg(test)]
#[path = "tests/parent_notify.rs"]
mod tests;
