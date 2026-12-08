//! Geometry of one device-independent stretch onto a context; 31fk§4.
//! The caller's extents are adjusted exactly as the reference adjusts them
//! before any pixel moves, all in device units:
//! - A copy from the image origin at equal extents, or any code but SRCCOPY,
//!   takes one source column (row) off a source wider (taller) than one when
//!   the destination is one column (row).
//! - A code other than SRCCOPY with equal negative destination and source
//!   extents runs forward from the far edge instead: both origins move by the
//!   extent, which lands the image one unit short of the mirrored span.
//! - The source row origin counts up from the bottom of a bottom-up image; a
//!   top-down image is measured the same way for a stretched SRCCOPY copy.
//! - The answer is the image height for SRCCOPY and the header's signed
//!   height for every other code; a source rectangle wholly outside the image
//!   draws nothing and answers 0.
use super::super::{BltCoords, SRCCOPY};

/// Adjusted destination and source (rows counted from the top of the image)
/// and the answer, or None when nothing is drawn. # C: O(1)
pub fn stretch_dib_geometry(dst: BltCoords, src: BltCoords, header_width: i32, header_height: i32, code: u32)
    -> Option<(BltCoords, BltCoords, i32)> {
    let (mut dst, mut src) = (dst, src);
    let height = header_height.checked_abs()?;
    let top_down = header_height < 0;
    let from_origin = src.x == 0 && src.y == 0 && src.width == dst.width && src.height == dst.height;
    if code != SRCCOPY || from_origin {
        if dst.width == 1 && src.width > 1 { src.width -= 1; }
        if dst.height == 1 && src.height > 1 { src.height -= 1; }
    }
    if code != SRCCOPY {
        if dst.width < 0 && dst.width == src.width {
            dst.x = dst.x.checked_add(dst.width)?; src.x = src.x.checked_add(src.width)?;
            dst.width = -dst.width; src.width = -src.width;
        }
        if dst.height < 0 && dst.height == src.height {
            dst.y = dst.y.checked_add(dst.height)?; src.y = src.y.checked_add(src.height)?;
            dst.height = -dst.height; src.height = -src.height;
        }
    }
    if !top_down || (code == SRCCOPY && !from_origin) { src.y = height.checked_sub(src.y)?.checked_sub(src.height)?; }
    if src.y >= height && i64::from(src.y) + i64::from(src.height) + 1 < i64::from(height) { src.y = height - 1; }
    else if src.y > 0 && i64::from(src.y) + i64::from(src.height) + 1 < 0 { src.y = -src.height - 1; }
    let span = super::super::blt::span_rect(src);
    if span.right <= 0 || span.bottom <= 0 || span.left >= header_width || span.top >= height || span.left >= span.right
        || span.top >= span.bottom { return None; }
    Some((dst, src, if code == SRCCOPY { height } else { header_height }))
}

#[cfg(test)]
#[path = "../tests/bitmap_stretch_dib.rs"]
mod tests;
