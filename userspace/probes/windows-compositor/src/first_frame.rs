//! When a bridge X window may be on the screen.
//!
//! A top level's X window is its whole Windows surface, and a desktop never
//! shows a top level's surface before the window has drawn into it: mapping
//! ahead of the first frame puts the server's fill, or whatever lay beneath,
//! where the window will be. A child control's X window shows its parent's
//! pixels until it draws, so a child is not held back.

/// Whether one window may be mapped now. `held` is whether its retained
/// surface holds any presented pixels. # C: O(1)
pub(crate) fn may_map(toplevel: bool, requested_visible: bool, width: u32, height: u32, held: bool) -> bool {
    requested_visible && width != 0 && height != 0 && (held || !toplevel)
}

#[cfg(test)]
#[path = "tests/first_frame.rs"]
mod tests;
