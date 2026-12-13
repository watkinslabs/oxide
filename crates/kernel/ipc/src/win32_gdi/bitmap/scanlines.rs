//! SetDIBitsToDevice treats the supplied rows as their own bitmap. Convert
//! the bottom-relative source request to display coordinates before usercopy.
use super::{DibHeader, BI_RLE4, BI_RLE8};
use super::super::BltCoords;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceBand {
    Empty(u32),
    Copy { header: DibHeader, source: BltCoords, reported: u32 },
}

impl DibHeader {
    /// GetDIBits counts rows from the bottom in either orientation and
    /// limits both orientations to the remaining image. # C: O(1)
    pub fn readback_lines(&self, start: u32, lines: u32) -> u32 {
        lines.min(self.height.unsigned_abs().saturating_sub(start))
    }

    /// The source buffer height and the return count may differ. Compressed
    /// streams use the rectangle extent and report the original height.
    /// A top-down band above the requested rectangle still reports its count.
    /// # C: O(1)
    pub fn device_band(&self, mut src: BltCoords, start: u32, lines: u32) -> DeviceBand {
        use DeviceBand::{Copy, Empty};
        if lines == 0 || src.width <= 0 || src.height <= 0 || !self.is_valid(true) { return Empty(0); }
        let height = self.height.unsigned_abs();
        let mut header = *self;
        let mut reported = lines;
        if matches!(self.compression, BI_RLE4 | BI_RLE8) {
            let (Some(w), Some(h)) = (src.x.checked_add(src.width), src.y.checked_add(src.height)) else { return Empty(0); };
            if w <= 0 || h <= 0 { return Empty(0); }
            header.width = w;
            header.height = h;
            src.y = 0;
            reported = height;
        } else {
            if start >= height { return Empty(0); }
            if !self.top_down() { reported = self.readback_lines(start, lines); }
            let mut y = i64::from(start) + i64::from(reported) - i64::from(src.y) - i64::from(src.height);
            if y >= i64::from(reported) { return Empty(if self.top_down() { reported } else { 0 }); }
            if y > 0 && !self.top_down() {
                reported -= y as u32;
                y = 0;
            }
            let Ok(y) = i32::try_from(y) else { return Empty(0); };
            src.y = y;
            header.height = if self.top_down() { -(reported.min(height) as i32) } else { reported as i32 };
            let Some(size) = header.image_size() else { return Empty(0); };
            header.size_image = size;
        }
        let outside = |start: i32, length: i32, bound: i32| start >= bound || start.saturating_add(length) <= 0;
        if outside(src.x, src.width, header.width) || outside(src.y, src.height, header.height.abs()) { return Empty(0); }
        Copy { header, source: src, reported }
    }
}

#[cfg(test)]
#[path = "../tests/bitmap_scanlines.rs"]
mod tests;
