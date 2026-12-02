//! When a bridge X window may be on the screen.
//!
//! A top level's X window is its whole Windows surface, and a desktop never
//! shows a top level's surface before the window has drawn into it: mapping
//! ahead of the first frame puts the server's fill, or whatever lay beneath,
//! where the window will be. A child control's X window shows its parent's
//! pixels until it draws, so a child is not held back.
//!
//! Drawing into a top level is not one frame either: a paint burst is
//! flushed as several partial frames, and the first of them is often only a
//! nonclient border or an erase. Mapping on that frame shows the rest of the
//! window as the server's black fill until the next one arrives. A top level
//! is therefore mapped only on a complete picture: once its frames cover all
//! of it, or once the kernel commits the burst they belong to.

/// Whether a top level's retained surface is a complete picture: it holds
/// every pixel of the window, or it holds pixels and the burst that
/// presented them has been committed. # C: O(1)
pub(crate) fn complete(held_any: bool, holds_whole: bool, committed: bool) -> bool { holds_whole || (committed && held_any) }

/// Whether one window may be mapped now. `complete` is whether its retained
/// surface is a complete picture. # C: O(1)
pub(crate) fn may_map(toplevel: bool, requested_visible: bool, width: u32, height: u32, complete: bool) -> bool {
    requested_visible && width != 0 && height != 0 && (complete || !toplevel)
}

#[cfg(test)]
#[path = "tests/first_frame.rs"]
mod tests;
