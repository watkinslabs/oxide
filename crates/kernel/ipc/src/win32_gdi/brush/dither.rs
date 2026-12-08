//! Ordered dithering of brush colours onto a monochrome destination; 31fk§4.
//! - A pattern brush realized for a one-bit destination thresholds each cell's
//!   luminance against the 16x16 ordered matrix at the cell's own pattern
//!   coordinates, unless the pattern is a monochrome device-dependent bitmap.
//! - A solid brush on a monochrome bitmap with no colour table whose colour is
//!   neither black nor white becomes an 8x8 pattern: each cell is white when
//!   its quarter-scaled grey plus the 8x8 matrix entry passes 63.
use alloc::vec::Vec;
use super::super::{GdiError, Rgb};
use super::super::bitmap::pixels;

const BLACK: u32 = 0;
const WHITE: u32 = 0x00ff_ffff;
/// Dither cell extent of a solid brush.
pub const SOLID_EXTENT: i32 = 8;
/// Order of the solid matrix (8 = 2^3) and of the pattern matrix (16 = 2^4).
const SOLID_ORDER: u32 = 3;
const PATTERN_ORDER: u32 = 4;
/// Luminance weights in percent and the rounding the solid threshold adds.
const WEIGHTS: [u32; 3] = [30, 59, 11];
const PERCENT: u32 = 100;
const SOLID_ROUNDING: u32 = 200;
const SOLID_SCALE: u32 = 400;
const SOLID_THRESHOLD: u32 = 63;
const PATTERN_THRESHOLD: u32 = 255;

/// Ordered-dither matrix entry of order 2^`order` at (x, y): each bit level,
/// finest first, contributes the 2x2 base entry [[0, 2], [3, 1]] at the next
/// lower power of four. # C: O(order)
pub fn bayer(order: u32, x: i32, y: i32) -> u32 {
    const BASE: [[u32; 2]; 2] = [[0, 2], [3, 1]];
    let mut value = 0;
    for level in 0..order {
        let (column, row) = (((x >> level) & 1) as usize, ((y >> level) & 1) as usize);
        value += BASE[row][column] << (2 * (order - 1 - level));
    }
    value
}

fn weighted(color: u32) -> u32 {
    WEIGHTS[0] * ((color >> 16) & 0xff) + WEIGHTS[1] * ((color >> 8) & 0xff) + WEIGHTS[2] * (color & 0xff)
}

/// One pattern cell dithered to the destination table entry nearest black or
/// white. # C: O(table)
pub fn pattern_cell(table: &[Rgb], color: u32, x: i32, y: i32) -> u32 {
    let level = weighted(color) / PERCENT + bayer(PATTERN_ORDER, x.rem_euclid(16), y.rem_euclid(16));
    let extreme = if level > PATTERN_THRESHOLD { WHITE } else { BLACK };
    table.get(pixels::nearest_index(table, extreme) as usize).map_or(extreme, Rgb::xrgb)
}

/// Whether a solid colour on a table-less monochrome destination is dithered
/// rather than mapped by the foreground rule. # C: O(1)
pub fn solid_needs_dither(color: u32) -> bool { color & WHITE != BLACK && color & WHITE != WHITE }

/// The 8x8 cells a dithered solid colour paints, rows first. # C: O(64)
pub fn solid_cells(color: u32) -> Result<Vec<u32>, GdiError> {
    let grey = (weighted(color) + SOLID_ROUNDING) / SOLID_SCALE;
    let mut cells = Vec::new();
    cells.try_reserve_exact((SOLID_EXTENT * SOLID_EXTENT) as usize).map_err(|_| GdiError::HandleLimit)?;
    for y in 0..SOLID_EXTENT { for x in 0..SOLID_EXTENT {
        cells.push(if grey + bayer(SOLID_ORDER, x, y) > SOLID_THRESHOLD { WHITE } else { BLACK });
    } }
    Ok(cells)
}

#[cfg(test)]
#[path = "../tests/brush_dither.rs"]
mod tests;
