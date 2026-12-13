//! Colour conversion between monochrome and colour contexts in a context-to-
//! context copy; 31fk§4.
//! A monochrome device-dependent bitmap carries no colour table of its own:
//! read into a colour destination, index 0 takes the destination's text
//! colour and index 1 its background colour. Written from any other source,
//! the stored source value is compared against the source background colour
//! encoded in the source's format (`bitmap/pixel_color.rs`): a match sets the
//! bit, everything else clears it. An indexed source, a monochrome DIB section
//! included, therefore compares table indices, and an A8R8G8B8 source its
//! whole word, so a background-coloured pixel with nonzero alpha clears its
//! bit and keeps its colour through a masked add. A window surface compares
//! its stored word the same way.
use alloc::vec::Vec;
use super::super::{Bitmap, GdiManager, SharedDcColors, GdiError, DcColor};
use super::{BltCoords, signed_span};
use super::super::bitmap::{pixels, mono_key};

const MONO_BPP: u32 = 1;
/// The two monochrome indices as surface words.
const MONO_CLEAR: u32 = 0x0000_0000;
const MONO_SET: u32 = 0x00ff_ffff;
const RGB_MASK: u32 = 0x00ff_ffff;

/// A source snapshot rebased to the portion the sampler can actually visit.
/// Keep the signed extents intact so clipping never changes the stretch phase.
pub(in crate::win32_gdi) struct CopyWindow {
    pub rect: BltCoords, pub width: i32, pub height: i32, pub words: Vec<u32>,
}

impl CopyWindow {
    /// # C: O(source rectangle intersected with the image)
    pub(in crate::win32_gdi) fn capture(src: BltCoords, width: i32, height: i32,
        pixel: impl Fn(i32, i32) -> u32) -> Result<Self, GdiError> {
        if width <= 0 || height <= 0 { return Err(GdiError::InvalidDimensions); }
        let (left, right) = signed_span(src.x, src.width, 0, width);
        let (top, bottom) = signed_span(src.y, src.height, 0, height);
        let (width, height) = (right - left, bottom - top);
        let count = (width as usize).checked_mul(height as usize).ok_or(GdiError::InvalidDimensions)?;
        let mut words = Vec::new();
        words.try_reserve_exact(count).map_err(|_| GdiError::HandleLimit)?;
        for y in top..bottom { for x in left..right { words.push(pixel(x, y)); } }
        Ok(Self { rect: BltCoords { x: src.x - left, y: src.y - top, ..src }, width, height, words })
    }
}

impl GdiManager {
    /// A DIBINDEX in a monochrome transfer is bounded by the actual table,
    /// including when different entries name the same RGB color. # C: O(table + palettes)
    fn mono_word(&self, dc: u32, bitmap: &Bitmap, color: u32) -> u32 {
        match self.dc_colorref(dc, color) {
            DcColor::Pixel(index) if (index as usize) < bitmap.color_table().len() => index,
            DcColor::Pixel(_) => 0,
            DcColor::Rgb(rgb) => mono_key(bitmap, rgb),
        }
    }

    /// When crossing a table-less bitmap boundary use storage values through
    /// the ROP. Resolve at most two palette entries for the entire copy.
    /// # C: O(DCs + bitmaps + palette + requested source pixels)
    pub(super) fn mono_copy(&self, src: u32, dst: u32, rect: BltCoords, colors: SharedDcColors,
        background: u32) -> Result<Option<CopyWindow>, GdiError> {
        let (Some(a), Some(b)) = (self.dc_bitmap(src), self.dc_bitmap(dst)) else { return Ok(None); };
        let source = self.bitmap(a)?;
        let target = self.bitmap(b)?;
        let mono = |b: &Bitmap| b.bpp == MONO_BPP && b.dib.is_none();
        let (expand, reduce) = (mono(source), mono(target));
        if expand == reduce { return Ok(None); }
        let (key, zero, one) = if expand {
            (1, self.mono_word(dst, target, colors.text), self.mono_word(dst, target, colors.background))
        } else { (self.mono_word(src, source, background), 0, 1) };
        CopyWindow::capture(rect, source.width, source.height, |x,y| {
            let value = pixels::raw_pixel(source.bits(), source.rows(), source.bpp, x, y);
            if value == Some(key) { one } else { zero }
        }).map(Some)
    }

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
        let colors = SharedDcColors { text: self.dc_rgb(dst, colors.text), background: self.dc_rgb(dst, colors.background), ..colors };
        let source_background = self.dc_rgb(src, source_background);
        let source = self.dc_bitmap(src).and_then(|handle| self.bitmap(handle).ok());
        if let (true, false, Some(bitmap)) = (src_mono, dst_mono, source) {
            let (text, background) = (colors.text & RGB_MASK, colors.background & RGB_MASK);
            return map_stored(bitmap, |index| if index.unwrap_or(0) == 0 { text } else { background });
        }
        if let (false, true, Some(bitmap)) = (src_mono, dst_mono, source) {
            let key = mono_key(bitmap, source_background);
            return map_stored(bitmap, |raw| if raw == Some(key) { MONO_SET } else { MONO_CLEAR });
        }
        let (width, height, mut raster) = self.dc_pixel_snapshot(src)?;
        if dst_mono && !src_mono {
            let key = source_background & RGB_MASK;
            for pixel in &mut raster { *pixel = if *pixel == key { MONO_SET } else { MONO_CLEAR }; }
        }
        Some((width, height, raster))
    }
}

impl GdiManager {
    /// Stored source values of a copy whose source and destination bitmaps
    /// share one storage format: depth, channel masks and colour table. The
    /// reference moves such values unconverted, so bits no channel names and
    /// indices past the table survive the copy. None when the formats differ
    /// or either context draws into its own surface. # C: O(DCs + bitmaps + source pixels)
    pub fn blt_stored_source(&self, src: u32, dst: u32) -> Option<(i32, i32, Vec<u32>)> {
        let source = self.bitmap(self.dc_bitmap(src)?).ok()?;
        let target = self.bitmap(self.dc_bitmap(dst)?).ok()?;
        if source.bpp != target.bpp || source.masks() != target.masks() || source.color_table() != target.color_table() { return None; }
        map_stored(source, |raw| raw.unwrap_or(0))
    }
}

/// One converted word per stored source value, rows top first.
/// # C: O(source pixels)
fn map_stored(bitmap: &Bitmap, convert: impl Fn(Option<u32>) -> u32) -> Option<(i32, i32, Vec<u32>)> {
    let (width, height) = (bitmap.width, bitmap.height);
    let count = (width as usize).checked_mul(height as usize)?;
    let mut raster = Vec::new();
    raster.try_reserve_exact(count).ok()?;
    for y in 0..height { for x in 0..width {
        raster.push(convert(pixels::raw_pixel(bitmap.bits(), bitmap.rows(), bitmap.bpp, x, y)));
    } }
    Some((width, height, raster))
}

#[cfg(test)]
#[path = "../tests/blt_mono.rs"]
mod tests;
