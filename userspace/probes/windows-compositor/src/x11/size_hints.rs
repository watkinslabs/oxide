//! WM_NORMAL_HINTS of a top level (ICCCM 4.1.2.3): the window's own position,
//! with static gravity, so a window manager that manages the window keeps the
//! client area where the Windows window rectangle puts it instead of placing
//! it by its own policy.
use super::Backend;
use crate::ffi;

/// Predefined `WM_NORMAL_HINTS` property atom.
pub(crate) const ATOM_WM_NORMAL_HINTS: ffi::Atom = 40;
/// Predefined `WM_SIZE_HINTS` property type atom.
pub(crate) const ATOM_WM_SIZE_HINTS: ffi::Atom = 41;
/// Program-specified position.
pub(crate) const P_POSITION: u32 = 1 << 2;
/// Program-specified window gravity.
pub(crate) const P_WIN_GRAVITY: u32 = 1 << 9;
/// The client keeps its root position; the frame goes around it.
pub(crate) const STATIC_GRAVITY: u32 = 10;
/// Words of a `WM_SIZE_HINTS` record.
pub(crate) const SIZE_HINTS_WORDS: usize = 18;
const FLAGS: usize = 0;
const X: usize = 1;
const Y: usize = 2;
const WIN_GRAVITY: usize = 17;

/// The record for a top level whose client sits at root `(x, y)`. # C: O(1)
pub(crate) fn normal_hints(x: i32, y: i32) -> [u32; SIZE_HINTS_WORDS] {
    let mut hints = [0u32; SIZE_HINTS_WORDS];
    hints[FLAGS] = P_POSITION | P_WIN_GRAVITY;
    hints[X] = x as u32;
    hints[Y] = y as u32;
    hints[WIN_GRAVITY] = STATIC_GRAVITY;
    hints
}

impl Backend {
    /// Publish a top level's position hints at creation. # C: O(1)
    pub(super) fn publish_size_hints(&self, xid: ffi::Window, x: i32, y: i32) { publish(self.conn, xid, x, y); }
}

/// Publish a top level's position hints; set at creation and again at every
/// placement, as the window's position changes. # C: O(1)
pub(super) fn publish(conn: *mut ffi::Connection, xid: ffi::Window, x: i32, y: i32) {
    let hints = normal_hints(x, y);
    // SAFETY: the live backend connection, an XID it created, and a buffer outliving the call.
    unsafe {
        ffi::xcb_change_property(conn, ffi::PROP_MODE_REPLACE, xid, ATOM_WM_NORMAL_HINTS, ATOM_WM_SIZE_HINTS, 32, SIZE_HINTS_WORDS as u32, hints.as_ptr() as *const _);
        ffi::xcb_flush(conn);
    }
}
