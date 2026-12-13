//! XOR image a bitmap caret copies; 31fk§4.
use alloc::vec::Vec;
use super::{BitmapPattern, GdiError, GdiManager, TextAttributes, pixels};

const RGB_MASK: u32 = 0x00ff_ffff;

impl GdiManager {
    /// Resolve the private copy a bitmap caret takes at creation: a
    /// device-dependent bitmap of the source's extent and depth holding its
    /// raw rows. A monochrome copy has no colour table and resolves through a
    /// default window DC's text (index 0) and background (index 1) colours;
    /// an indexed copy uses its depth's default table. Rows are XRGB, row-major,
    /// and the source stays the caller's to delete. A copy larger than
    /// `max_pixels` is refused before allocation. # C: O(width*height)
    pub fn caret_image(&self, handle: u32, max_pixels: usize) -> Result<(i32, i32, Vec<u32>), GdiError> {
        let bitmap = self.bitmap(handle)?;
        let (width, height) = (bitmap.width, bitmap.height);
        let count = (width as usize).checked_mul(height as usize).ok_or(GdiError::InvalidDimensions)?;
        if count > max_pixels { return Err(GdiError::InvalidDimensions); }
        let table = if bitmap.bpp != 1 && pixels::is_indexed(bitmap.bpp) { pixels::default_table(bitmap.bpp).ok_or(GdiError::HandleLimit)? } else { Vec::new() };
        let mut bits = Vec::new();
        bits.try_reserve_exact(bitmap.bits().len()).map_err(|_| GdiError::HandleLimit)?;
        bits.extend_from_slice(bitmap.bits());
        let copy = BitmapPattern { format: super::PatternFormat::default(), width, height, bpp: bitmap.bpp, rows: bitmap.rows(), bits, table,
            masks: bitmap.masks(), pal: Vec::new() };
        let colors = TextAttributes::default();
        let mut out = Vec::new();
        out.try_reserve_exact(count).map_err(|_| GdiError::HandleLimit)?;
        for y in 0..height { for x in 0..width {
            out.push(copy.pixel(x, y, colors.foreground, colors.background).ok_or(GdiError::InvalidDimensions)? & RGB_MASK);
        } }
        Ok((width, height, out))
    }
}

#[cfg(test)]
#[path = "../tests/bitmap_caret.rs"]
mod tests;
