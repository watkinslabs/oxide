//! Masked and parallelogram blits; 31fk§4.
use super::super::{GdiError, GdiManager, SharedDcColors};
use super::{BltCoords, COLORONCOLOR, rop, rop3};

/// The determinant below which a parallelogram is degenerate. The reference
/// compares the absolute determinant against one hundred-thousandth; these
/// coordinates are whole device units, so the only degenerate case is zero.
const DEGENERATE_DETERMINANT: i64 = 0;

impl GdiManager {
    /// Combine two raster operations through a monochrome mask: a set mask bit
    /// takes the foreground code's third byte, a clear one the fourth. No mask
    /// leaves the foreground code alone over the whole rectangle.
    /// # C: O(DCs + source pixels + destination pixels)
    pub fn mask_blt(&mut self, dst: u32, x: i32, y: i32, width: i32, height: i32, src: u32, src_x: i32, src_y: i32,
        mask: Option<u32>, mask_x: i32, mask_y: i32, code: u32, colors: SharedDcColors, source_background: u32) -> Result<(), GdiError> {
        self.mask_blt_rects(dst, BltCoords { x, y, width, height }, src,
            BltCoords { x: src_x, y: src_y, width, height }, mask, mask_x, mask_y, code, colors, source_background)
    }

    /// The two DCs may map the same logical extent to different pixel spans.
    /// # C: O(DCs + source pixels + clipped destination pixels)
    pub fn mask_blt_rects(&mut self, dst: u32, dst_rect: BltCoords, src: u32, src_rect: BltCoords,
        mask: Option<u32>, mask_x: i32, mask_y: i32, code: u32, colors: SharedDcColors, source_background: u32) -> Result<(), GdiError> {
        let Some(mask) = mask else {
            return self.stretch_blt(dst, dst_rect, src, src_rect, code, colors, source_background, COLORONCOLOR);
        };
        if [dst_rect.width, dst_rect.height, src_rect.width, src_rect.height].contains(&0) { return Err(GdiError::InvalidDimensions); }
        let (foreground, background) = ((code >> 16) as u8, (code >> 24) as u8);
        let pattern = self.bitmap_pattern(mask)?;
        let fill = self.realized_brush_fill(dst, colors)?;
        let (src_rect, stored) = match self.mono_copy(src, dst, src_rect, colors, source_background)? {
            Some(copy) => (copy.rect, Some((copy.width, copy.height, copy.words))),
            None => (src_rect, self.blt_stored_source(src, dst)),
        };
        let is_stored = stored.is_some();
        let (source_width, source_height, source) = match stored { Some(raster) => raster,
            None => self.blt_source_raster(src, dst, colors, source_background).ok_or(GdiError::NoSuchObject)? };
        let sample = rop::Sampler { pixels: &source, width: source_width, height: source_height, mode: COLORONCOLOR, written: None };
        let bounds = super::span_rect(dst_rect);
        self.add_clipped_bounds(dst, bounds)?;
        let mut target = self.raster_dc(dst)?;
        let clip = target.bounds();
        for row in bounds.top.max(clip.top)..bounds.bottom.min(clip.bottom) {
            for column in bounds.left.max(clip.left)..bounds.right.min(clip.right) {
                let source_pixel = sample.at(dst_rect, src_rect, column, row).unwrap_or(0);
                let Some(brush) = fill.pixel(&target, column, row) else { continue; };
                // A mask cell outside the mask bitmap selects the background
                // code, which is what an unset monochrome bit does.
                // A monochrome pattern resolves index zero to the first colour
                // given; a set mask bit is index one and selects the foreground.
                let mask_column = mask_x.saturating_add(column.saturating_sub(bounds.left));
                let mask_row = mask_y.saturating_add(row.saturating_sub(bounds.top));
                let set = pattern.pixel(mask_column, mask_row, 0, 1) == Some(1);
                let table = if set { foreground } else { background };
                let source_pixel = if is_stored { source_pixel } else { target.pixel_value(source_pixel) };
                target.update_stored(column, row, |old| rop3(table, brush, source_pixel, old));
            }
        }
        Ok(())
    }

    /// Copy a source rectangle onto a parallelogram named by its upper-left,
    /// upper-right and lower-left corners. A degenerate parallelogram is
    /// refused before the destination context is touched.
    /// # C: O(DCs + source pixels + destination pixels)
    pub fn plg_blt(&mut self, dst: u32, points: [(i32, i32); 3], src: u32, src_x: i32, src_y: i32,
        width: i32, height: i32, mask: Option<u32>, mask_x: i32, mask_y: i32, colors: SharedDcColors,
        source_background: u32) -> Result<(), GdiError> {
        if determinant(src_x, src_y, width, height) == DEGENERATE_DETERMINANT { return Err(GdiError::InvalidDimensions); }
        let (upper_left, upper_right, lower_left) = (points[0], points[1], points[2]);
        // An axis-aligned parallelogram is a plain masked copy into it.
        if upper_left.1 != upper_right.1 || upper_left.0 != lower_left.0 { return Err(GdiError::InvalidDimensions); }
        let (target_width, target_height) = (upper_right.0 - upper_left.0, lower_left.1 - upper_left.1);
        if target_width != width || target_height != height { return Err(GdiError::InvalidDimensions); }
        self.mask_blt(dst, upper_left.0, upper_left.1, width, height, src, src_x, src_y, mask, mask_x, mask_y,
            super::SRCCOPY, colors, source_background)
    }
}

/// Twice the area of the source triangle the transform is derived from. # C: O(1)
fn determinant(x: i32, y: i32, width: i32, height: i32) -> i64 {
    let (x, y, width, height) = (i64::from(x), i64::from(y), i64::from(width), i64::from(height));
    let (right, bottom) = (x + width, y + height);
    right * (bottom - y) - x * (y - y) - x * (bottom - y)
}

#[cfg(test)]
#[path = "../tests/blt_mask.rs"]
mod tests;
