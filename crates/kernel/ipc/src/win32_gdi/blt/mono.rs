//! Colour conversion between monochrome and colour contexts in a context-to-
//! context copy; 31fk§4.
//! A monochrome device-dependent bitmap carries no colour table of its own:
//! read into a colour destination, index 0 takes the destination's text
//! colour and index 1 its background colour; written from a colour source,
//! a pixel whose whole stored word equals the source's background colour sets
//! the bit and every other pixel clears it. The background colour carries a
//! zero alpha byte, so an A8R8G8B8 pixel of that colour with nonzero alpha
//! clears its bit and keeps its colour through a masked add. A monochrome DIB
//! section carries a table and converts through it like any other indexed image.
use alloc::vec::Vec;
use super::super::{GdiManager, SharedDcColors};
use super::super::bitmap::pixels;

const MONO_BPP: u32 = 1;
/// The two monochrome indices as surface words.
const MONO_CLEAR: u32 = 0x0000_0000;
const MONO_SET: u32 = 0x00ff_ffff;
const RGB_MASK: u32 = 0x00ff_ffff;

impl GdiManager {
    /// Whether a context draws into a monochrome bitmap with no colour table
    /// of its own. # C: O(DCs + bitmaps)
    pub fn dc_is_table_less_mono(&self, dc: u32) -> bool {
        self.dc_bitmap(dc).and_then(|handle| self.bitmap(handle).ok())
            .is_some_and(|bitmap| bitmap.bpp == MONO_BPP && bitmap.dib.is_none())
    }

    /// Source pixels of a context-to-context copy, already converted to the
    /// destination's colour model. `colors` are the destination's, and
    /// `source_background` the source context's background colour.
    /// # C: O(DCs + bitmaps + source pixels)
    pub fn blt_source_raster(&self, src: u32, dst: u32, colors: SharedDcColors, source_background: u32)
        -> Option<(i32, i32, Vec<u32>)> {
        let (src_mono, dst_mono) = (self.dc_is_table_less_mono(src), self.dc_is_table_less_mono(dst));
        if src_mono && !dst_mono {
            let bitmap = self.bitmap(self.dc_bitmap(src)?).ok()?;
            let (width, height) = (bitmap.width, bitmap.height);
            let count = (width as usize).checked_mul(height as usize)?;
            let mut raster = Vec::new();
            raster.try_reserve_exact(count).ok()?;
            for y in 0..height { for x in 0..width {
                let index = pixels::raw_pixel(bitmap.bits(), bitmap.stride(), MONO_BPP, x, y).unwrap_or(0);
                raster.push(if index == 0 { colors.text & RGB_MASK } else { colors.background & RGB_MASK });
            } }
            return Some((width, height, raster));
        }
        let (width, height, mut raster) = self.dc_pixel_snapshot(src)?;
        if dst_mono && !src_mono {
            let key = source_background & RGB_MASK;
            for pixel in &mut raster { *pixel = if *pixel == key { MONO_SET } else { MONO_CLEAR }; }
        }
        Some((width, height, raster))
    }
}

#[cfg(test)]
#[path = "../tests/blt_mono.rs"]
mod tests;
