//! Text alignment of one ExtTextOut run and the answer its draw hands back.
//!
//! The reference point names the run's left edge, centre or right edge, and
//! its top, baseline or bottom; a current-position run starts at the DC's
//! current position and leaves it after the run (left edge) or before it
//! (right edge). A centred current-position run leaves the position alone, as
//! does a run of no text.

/// `TA_UPDATECP`: the run starts at, and moves, the current position.
pub const TA_UPDATECP: u32 = 0x0001;
/// `TA_RIGHT`: the reference point is the run's right edge.
pub const TA_RIGHT: u32 = 0x0002;
/// `TA_CENTER`: the reference point is the run's horizontal centre. The
/// horizontal field is two bits: the fourth value names no edge and neither
/// moves the run nor the current position.
pub const TA_CENTER: u32 = 0x0006;
/// `TA_BOTTOM`: the reference point is the bottom of the character cell.
pub const TA_BOTTOM: u32 = 0x0008;
/// `TA_BASELINE`: the reference point is on the baseline.
pub const TA_BASELINE: u32 = 0x0018;
const HORIZONTAL: u32 = TA_CENTER;
const VERTICAL: u32 = TA_BASELINE;

/// The cell's top-left corner a run is rasterized from, for reference point
/// `(x, y)`, a run `width` pixels wide and a cell `ascent` above and `descent`
/// below the baseline. # C: O(1)
pub fn aligned_origin(x: i32, y: i32, alignment: u32, width: i32, ascent: i32, descent: i32) -> Option<(i32, i32)> {
    let left = match alignment & HORIZONTAL {
        TA_CENTER => x.checked_sub(width / 2)?,
        TA_RIGHT => x.checked_sub(width)?,
        _ => x,
    };
    // Only a top or bottom reference moves the point to the baseline; any
    // other vertical bits leave it there already.
    let top = match alignment & VERTICAL {
        0 => y,
        TA_BOTTOM => y.checked_sub(descent)?.checked_sub(ascent)?,
        _ => y.checked_sub(ascent)?,
    };
    Some((left, top))
}

/// The current position a current-position run of `count` units and
/// `width` pixels leaves, from its logical reference point. # C: O(1)
pub fn updated_position(alignment: u32, count: u32, point: (i32, i32), width: i32) -> Option<(i32, i32)> {
    if alignment & TA_UPDATECP == 0 || count == 0 { return None; }
    match alignment & HORIZONTAL {
        0 => Some((point.0.checked_add(width)?, point.1)),
        TA_RIGHT => Some((point.0.checked_sub(width)?, point.1)),
        _ => None,
    }
}

/// Bit a successful draw answer always carries.
pub const TEXT_DRAWN: u64 = 1;

/// The answer one drawn run hands back: drawn, and its advance width. # C: O(1)
pub fn text_answer(width: i32) -> u64 { TEXT_DRAWN | (width as u32 as u64) << 32 }
/// Whether an answer reports a drawn run. # C: O(1)
pub fn answer_drawn(answer: u64) -> bool { answer & TEXT_DRAWN != 0 }
/// The advance width a drawn answer carries. # C: O(1)
pub fn answer_width(answer: u64) -> i32 { (answer >> 32) as u32 as i32 }

#[cfg(test)]
#[path = "tests/alignment.rs"]
mod tests;
