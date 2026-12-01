//! The extent a window actually has on the display.
//!
//! The display server is the authority on a mapped window's size. A window
//! manager frames, constrains or tiles what the application asked for and
//! reports the result in a configure notification; the size the client
//! requested is a request, never a fact. A client that keeps the requested
//! extent instead measures every later frame against a size the window no
//! longer has, and a frame whose surface does not describe its window cannot
//! be put on it: every one is refused and the window keeps whatever pixels it
//! already had, which on screen is an application that stopped drawing.

use syscall::nt_compositor::MAX_DIMENSION;
use crate::{protocol::Frame, Rect};

/// Smallest drawable dimension accepted by the display protocol.
const MIN_DRAWABLE: u32 = 1;

/// An empty logical rectangle has one minimal backing drawable; neither
/// padded axis becomes application geometry. # C: O(1)
pub(crate) fn backing(logical: (u32, u32)) -> (u32, u32) {
    if logical.0 == 0 || logical.1 == 0 { (MIN_DRAWABLE, MIN_DRAWABLE) } else { logical }
}

/// Backing notifications remain synthetic geometry for as long as the
/// canonical requested rectangle is empty, including repeated moves. # C: O(1)
pub(crate) fn is_empty_backing(logical: (u32, u32), reported: (i32, i32)) -> bool {
    (logical.0 == 0 || logical.1 == 0) && reported == (MIN_DRAWABLE as i32, MIN_DRAWABLE as i32)
}

/// Compare expanded request serials across wrap while a configure is pending.
/// Events preceding that request cannot overwrite its logical geometry. # C: O(1)
pub(crate) fn obsolete_configure(received: u32, expected: u32) -> bool {
    (received.wrapping_sub(expected) as i32) < 0
}

/// The extent to retain after a configure notification, or `None` when there
/// is nothing to adopt: an unusable size names no window, and a size already
/// held is not a change.
///
/// # C: O(1)
pub fn notified(held: (u32, u32), reported: (u32, u32)) -> Option<(u32, u32)> {
    let (width, height) = reported;
    if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION { return None; }
    (reported != held).then_some(reported)
}

/// Whether a surface captured for `held` still describes a window of
/// `extent`. A surface of the wrong extent is not a smaller picture of the
/// window: its rows are the wrong length, so no row of it can be read out at
/// the window's coordinates.
///
/// # C: O(1)
pub fn surface_survives(held: (u32, u32), extent: (u32, u32)) -> bool { held == extent }

/// A frame captured for a different extent than the window holds now (the
/// window was resized between capture and delivery) is clipped to the window,
/// as a surface flush onto a native window is: the overlap is presented and
/// the rest dropped. `None` when no damaged pixel lies inside the window.
/// # C: O(damage pixels)
pub(crate) fn fit(frame: &Frame, width: u32, height: u32) -> Option<Frame> {
    let right = frame.damage.right.min(i32::try_from(width).ok()?);
    let bottom = frame.damage.bottom.min(i32::try_from(height).ok()?);
    if right <= frame.damage.left || bottom <= frame.damage.top { return None; }
    let row = usize::try_from(right - frame.damage.left).ok()?;
    let rows = usize::try_from(bottom - frame.damage.top).ok()?;
    let mut pixels = Vec::with_capacity(row.checked_mul(rows)?);
    for index in 0..rows { pixels.extend_from_slice(frame.row(index)?.get(..row)?); }
    let damage = Rect { left: frame.damage.left, top: frame.damage.top, right, bottom };
    Frame::new(width, height, u32::try_from(row).ok()?, pixels, damage).ok()
}

#[cfg(test)]
#[path = "tests/extent.rs"]
mod tests;
