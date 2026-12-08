//! Mouse capture: the window that receives pointer input regardless of where
//! the pointer is, plus the menu-mode and move/size roles the same request
//! carries.

use super::{WindowError, WindowId, WindowManager};

/// Sent, not posted, to the window that loses the capture, naming the new one.
pub const WM_CAPTURECHANGED: u32 = 0x0215;
/// The capture request also claims the menu-tracking role.
pub const CAPTURE_MENU: u32 = 0x0001;
/// The capture request also claims the move/size-tracking role.
pub const CAPTURE_MOVESIZE: u32 = 0x0002;

impl WindowManager {
    /// # C: O(1)
    pub fn capture_window(&self) -> Option<WindowId> { self.capture }
    /// # C: O(1)
    pub fn menu_owner(&self) -> Option<WindowId> { self.menu_owner }
    /// # C: O(1)
    pub fn move_size_window(&self) -> Option<WindowId> { self.move_size }

    /// Install or clear the capture window and answer the previous one.
    ///
    /// A window of a thread off the caller's input is refused; clearing is always
    /// admitted. While a menu owns the capture, only a request that also claims
    /// the menu role may change it. The caller then sends the previous window
    /// WM_CAPTURECHANGED (`capture_changed`) once the state is released: the
    /// message is synchronous, so the loser's procedure runs before the
    /// capture request returns.
    /// # C: O(N_windows); # Sleeps: no
    pub fn set_capture_window(&mut self, tid: u64, hwnd: Option<WindowId>, flags: u32) -> Result<Option<WindowId>, WindowError> {
        if let Some(id) = hwnd {
            let record = self.get(id).ok_or(WindowError::NoSuchWindow)?;
            if !self.shares_input(record.owner_tid, tid) { return Err(WindowError::WrongThread); }
        }
        if self.menu_owner.is_some() && flags & CAPTURE_MENU == 0 { return Err(WindowError::WrongThread); }
        let previous = self.capture;
        self.capture = hwnd;
        self.menu_owner = if flags & CAPTURE_MENU != 0 { hwnd } else { None };
        self.move_size = if flags & CAPTURE_MOVESIZE != 0 { hwnd } else { None };
        Ok(previous)
    }
}

/// The WM_CAPTURECHANGED one capture change sends: to the previous window,
/// with the new window as lParam; none when there was no previous window.
/// # C: O(1)
pub fn capture_changed(previous: Option<WindowId>, new: Option<WindowId>) -> Option<(WindowId, i64)> {
    previous.map(|old| (old, new.map_or(0, |id| i64::from(id.raw()))))
}

#[cfg(test)]
#[path = "tests/capture.rs"]
mod tests;
