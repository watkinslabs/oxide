//! Drawing bounds a line run adds: each vertex widened by the pen's reach.
use super::{PenLog, PS_GEOMETRIC, PS_TYPE_MASK};
use crate::win32_gdi::{Rect, empty_bounds, add_bounds_rect};

const PS_ENDCAP_MASK: u32 = 0x0f00;
const PS_ENDCAP_SQUARE: u32 = 0x0100;
const PS_JOIN_MASK: u32 = 0xf000;
const PS_JOIN_MITER: u32 = 0x2000;

/// Device width a pen strokes with: zero means one pixel, a null pen none.
/// # C: O(1)
pub fn device_width(log: &PenLog, null: bool) -> u32 { if null { 0 } else { log.width.max(1) } }

/// Distance from each vertex a stroke may paint. A cosmetic one-pixel pen
/// reaches only the vertex pixel; a wide or geometric pen is estimated from
/// its width, join and end cap: a mitred join reaches five times as far and a
/// square cap half as far again, while other joins reach half the width, or
/// three quarters with a square cap. # C: O(1)
pub fn pen_reach(log: &PenLog, width: u32) -> i32 {
    if log.style & PS_TYPE_MASK != PS_GEOMETRIC && width <= 1 { return 0; }
    let mut reach = width as i32 + 2;
    if log.style & PS_JOIN_MASK == PS_JOIN_MITER {
        reach *= 5;
        if log.style & PS_ENDCAP_MASK == PS_ENDCAP_SQUARE { reach = (reach * 3 + 1) / 2; }
    } else if log.style & PS_ENDCAP_MASK == PS_ENDCAP_SQUARE { reach -= reach / 4; }
    else { reach = (reach + 1) / 2; }
    reach
}

/// Union of every vertex's reach square, in device space. # C: O(N_points)
pub fn line_run_bounds(reach: i32, points: &[(i32, i32)]) -> Rect {
    let mut bounds = empty_bounds();
    for &(x, y) in points {
        add_bounds_rect(&mut bounds, &Rect { left: x.saturating_sub(reach), top: y.saturating_sub(reach),
            right: x.saturating_add(reach).saturating_add(1), bottom: y.saturating_add(reach).saturating_add(1) });
    }
    bounds
}

#[cfg(test)]
#[path = "tests/bounds.rs"]
mod tests;
