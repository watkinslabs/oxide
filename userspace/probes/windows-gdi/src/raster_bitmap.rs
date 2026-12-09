//! A bitmap face realized at an integer scale: metrics from its `FNT`
//! header, advances from its character table, pixels replicated by the
//! scale. Characters reach the face through its code page, one byte each.
use std::sync::Arc;
use crate::fnt::BitmapFace;
use super::{RasterError, RasterSurface, FontMeasurement, GlyphRaster, MAX_TEXT_PIXELS, blend};
use syscall::nt_native_gdi as abi;

/// `FW_BOLD`: the weight a synthesized bold face reports.
const FW_BOLD: i32 = 700;
const COVERED: u8 = 0xff;
/// Glyph indices of a bitmap face: one per byte code.
const BYTE_GLYPHS: u16 = 256;
/// Code page record: header size in words, then (after the header and one
/// offset word) the 256-entry byte-to-character table.
const NLS_HEADER_WORDS: usize = 0;
const NLS_CODEPAGE_WORD: usize = 1;
const NLS_TABLE_ENTRIES: usize = 256;

/// The scale one selection realizes a bitmap face at: integer rows, the
/// horizontal factor (the logical width's ratio or the row scale), and
/// whether bold is synthesized.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BitmapScale { pub scale_y: i32, pub scale_x: f64, pub fake_bold: bool }

/// One single-byte code page's byte-to-character table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodePage { pub codepage: u32, pub table: [u16; NLS_TABLE_ENTRIES] }

impl CodePage {
    /// The byte-to-character table of one code page data file. # C: O(256)
    pub fn from_nls(bytes: &[u8]) -> Option<Self> {
        let word = |index: usize| Some(u16::from_le_bytes(bytes.get(index * 2..index * 2 + 2)?.try_into().ok()?));
        let header = usize::from(word(NLS_HEADER_WORDS)?);
        let codepage = u32::from(word(NLS_CODEPAGE_WORD)?);
        let mut table = [0u16; NLS_TABLE_ENTRIES];
        for (index, slot) in table.iter_mut().enumerate() { *slot = word(header + 1 + index)?; }
        Some(Self { codepage, table })
    }

    /// A table mapping each byte to the character of the same value: the
    /// symbol code page, which indexes a face by the character's low byte.
    pub fn identity(codepage: u32) -> Self {
        let mut table = [0u16; NLS_TABLE_ENTRIES];
        for (index, slot) in table.iter_mut().enumerate() { *slot = index as u16; }
        Self { codepage, table }
    }

    /// The byte that maps exactly to one character, none when the code page
    /// cannot carry it. # C: O(256)
    pub fn to_byte(&self, unit: u16) -> Option<u8> {
        self.table.iter().position(|mapped| *mapped == unit).map(|byte| byte as u8)
    }
}

pub struct BitmapRealization { face: Arc<BitmapFace>, scale: BitmapScale, codepage: Arc<CodePage> }

impl BitmapRealization {
    pub(super) fn new(face: Arc<BitmapFace>, scale: BitmapScale, codepage: Arc<CodePage>) -> Self { Self { face, scale, codepage } }

    fn scale_x(&self, value: i32) -> i32 { (f64::from(value) * self.scale.scale_x).round() as i32 }
    fn bold(&self) -> i32 { i32::from(self.scale.fake_bold) }

    /// Rows of the realized cell. # C: O(1)
    pub fn cell_height(&self) -> i32 { i32::from(self.face.header.pixel_height) * self.scale.scale_y }

    /// The glyph index GDI exposes for one character: its byte in the
    /// face's code page, 0 when the code page cannot carry it. A bitmap
    /// face's glyph index space is its byte space. # C: O(256)
    pub fn glyph_for(&self, code: u32) -> u16 {
        u16::try_from(code).ok().and_then(|unit| self.codepage.to_byte(unit)).map_or(0, u16::from)
    }

    /// The byte space: every index names a cell, those outside the face's
    /// range the default character's. # C: O(1)
    pub fn glyph_count(&self) -> u16 { BYTE_GLYPHS }

    /// The cell one glyph index (a byte code) draws. # C: O(1)
    fn cell(&self, glyph: u16) -> Result<&crate::fnt::BitmapGlyph, RasterError> {
        self.face.glyph(self.face.glyph_index(u32::from(glyph))).ok_or(RasterError::InvalidFont)
    }

    /// The advance one glyph index takes at this scale. # C: O(1)
    pub fn advance(&self, glyph: u16) -> Result<i32, RasterError> {
        let width = self.cell(glyph)?.width;
        Ok(self.scale_x(i32::from(width)) + self.bold())
    }

    /// The characters the face carries, through its code page. # C: O(chars)
    pub fn character_codes(&self) -> Vec<u32> {
        let header = &self.face.header;
        let mut codes: Vec<u32> = (header.first_char..=header.last_char).map(|byte| u32::from(self.codepage.table[usize::from(byte)])).collect();
        codes.sort_unstable();
        codes.dedup();
        codes
    }

    /// The complete `TEXTMETRICW` record: header metrics scaled, the
    /// synthesized bold's widths (one column before scaling) and overhang
    /// (one pixel), raw character codes. # C: O(1)
    pub fn text_metrics_w(&self) -> [u8; 60] {
        let h = &self.face.header;
        let y = |value: u16| i32::from(value) * self.scale.scale_y;
        let height = y(h.pixel_height);
        let ascent = y(h.ascent);
        let weight = if self.scale.fake_bold { FW_BOLD } else { i32::from(h.weight) };
        let mut bytes = [0u8; 60];
        for (index, value) in [height, ascent, height - ascent, y(h.internal_leading), y(h.external_leading),
            self.scale_x(i32::from(h.avg_width) + self.bold()), self.scale_x(i32::from(h.max_width) + self.bold()), weight,
            // The synthesized bold's overhang is one pixel at any scale: the record's
            // own overhang (none) is scaled, then the bold column added.
            self.bold(), i32::from(h.horizontal_res), i32::from(h.vertical_res)].into_iter().enumerate() {
            bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        let first = u16::from(h.first_char);
        for (index, value) in [first, u16::from(h.last_char), u16::from(h.default_char) + first, u16::from(h.break_char) + first]
            .into_iter().enumerate() { bytes[44 + index * 2..46 + index * 2].copy_from_slice(&value.to_le_bytes()); }
        bytes[52] = h.italic;
        bytes
    }

    /// Cumulative advances of glyph indices. # C: O(N_glyphs)
    pub fn measure_glyphs(&self, glyphs: &[u16], max_extent: i32) -> Result<FontMeasurement, RasterError> {
        let mut cumulative = Vec::with_capacity(glyphs.len());
        let mut total = 0i32;
        for glyph in glyphs {
            total = total.checked_add(self.advance(*glyph)?).ok_or(RasterError::TooLarge)?;
            cumulative.push(total);
        }
        let fit = cumulative.iter().take_while(|p| **p as u32 <= max_extent as u32).count() as u32;
        let height = if glyphs.is_empty() { 0 } else { self.cell_height() };
        Ok(FontMeasurement { width: total, height, fit, cumulative })
    }

    /// Cumulative advances of UTF-16 units, one character each. # C: O(N_units)
    pub fn measure_utf16(&self, text: &[u16], max_extent: i32) -> Result<FontMeasurement, RasterError> {
        let glyphs: Vec<u16> = text.iter().map(|unit| self.glyph_for(u32::from(*unit))).collect();
        self.measure_glyphs(&glyphs, max_extent)
    }

    /// One character's advance in sub-pixel units. # C: O(256)
    pub fn scaled_advance(&self, character: char, scale: i32) -> u16 {
        let advance = self.advance(self.glyph_for(character as u32)).unwrap_or(0).saturating_mul(scale);
        advance.clamp(0, i32::from(u16::MAX)) as u16
    }

    /// Indices of UTF-16 units; a unit the face lacks is the default or the
    /// missing marker. # C: O(N_units)
    pub fn glyph_indices(&self, text: &[u16], default: u16, mark_missing: bool) -> Vec<u16> {
        text.iter().map(|unit| match self.glyph_for(u32::from(*unit)) { 0 if mark_missing => u16::MAX, 0 => default, glyph => glyph }).collect()
    }

    /// The glyph index of the face's default character. # C: O(1)
    pub fn default_glyph(&self) -> u16 { u16::from(self.face.header.default_char) + u16::from(self.face.header.first_char) }

    /// A bitmap cell's ABC: no overhang on either side. # C: O(1)
    pub fn glyph_abc(&self, glyph: u16) -> Result<[i32; 3], RasterError> {
        let width = self.scale_x(i32::from(self.cell(glyph)?.width));
        Ok([0, width, self.advance(glyph)? - width])
    }

    /// One glyph's cell coverage at this scale. # C: O(pixels)
    pub fn glyph_raster(&self, glyph: u16) -> Result<GlyphRaster, RasterError> {
        let (width, height, coverage) = self.scaled_pixels(glyph)?;
        let descent = i32::from(self.face.header.pixel_height - self.face.header.ascent) * self.scale.scale_y;
        Ok(GlyphRaster { left: 0, bottom: -descent, width, height, advance: self.advance(glyph)?, coverage })
    }

    /// Replicated, emboldened pixels of one glyph. # C: O(pixels)
    fn scaled_pixels(&self, glyph: u16) -> Result<(usize, usize, Vec<u8>), RasterError> {
        let source = self.cell(glyph)?;
        let (rows, columns) = (usize::from(self.face.header.pixel_height), usize::from(source.width));
        let width = usize::try_from(self.scale_x(columns as i32) + self.bold()).map_err(|_| RasterError::TooLarge)?;
        let height = rows * self.scale.scale_y as usize;
        let mut coverage = vec![0u8; width.checked_mul(height).filter(|n| *n <= MAX_TEXT_PIXELS).ok_or(RasterError::TooLarge)?];
        for y in 0..height { for x in 0..width {
            let lit = |x: usize| { let sx = (x as f64 / self.scale.scale_x) as usize;
                sx < columns && source.pixels[(y / self.scale.scale_y as usize) * columns + sx] != 0 };
            if lit(x) || (self.scale.fake_bold && x > 0 && lit(x - 1)) { coverage[y * width + x] = COVERED; }
        } }
        Ok((width, height, coverage))
    }

    /// Rasterize glyph indices or UTF-16 into one cell-high tile. # C: O(N_text + pixels)
    pub fn rasterize_positioned(&self, text: &[u16], advances: Option<&[i32]>, flags: u32,
        foreground: u32, background: Option<u32>) -> Result<(i32, i32, RasterSurface), RasterError> {
        let paired = flags & abi::PDY != 0;
        let stride = if paired { 2 } else { 1 };
        if flags & !(abi::OPAQUE | abi::CLIPPED | abi::GLYPH_INDEX | abi::PDY | abi::IGNORE_LANGUAGE) != 0
            || text.len() > abi::MAX_UNITS as usize || advances.is_some_and(|a| a.len() != text.len() * stride) { return Err(RasterError::InvalidSize); }
        let glyphs: Vec<u16> = if flags & abi::GLYPH_INDEX != 0 { text.to_vec() } else { text.iter().map(|u| self.glyph_for(u32::from(*u))).collect() };
        let cell = i64::from(self.cell_height());
        let (mut pen_x, mut pen_y) = (0i64, 0i64);
        let mut bounds = [0i64, 0, 1, cell];
        let mut placed = Vec::with_capacity(glyphs.len());
        for (index, glyph) in glyphs.iter().enumerate() {
            let (width, height, coverage) = self.scaled_pixels(*glyph)?;
            bounds = [bounds[0].min(pen_x), bounds[1].min(pen_y), bounds[2].max(pen_x + width as i64), bounds[3].max(pen_y + height as i64)];
            placed.push((pen_x, pen_y, width, height, coverage));
            match advances {
                Some(a) => { pen_x += i64::from(a[index * stride]); if paired { pen_y += i64::from(a[index * stride + 1]); } }
                None => pen_x += i64::from(self.advance(*glyph)?),
            }
            bounds[0] = bounds[0].min(pen_x); bounds[2] = bounds[2].max(pen_x);
        }
        let width = usize::try_from(bounds[2] - bounds[0]).map_err(|_| RasterError::TooLarge)?;
        let height = usize::try_from(bounds[3] - bounds[1]).map_err(|_| RasterError::TooLarge)?;
        let count = width.checked_mul(height).filter(|n| *n <= MAX_TEXT_PIXELS).ok_or(RasterError::TooLarge)?;
        let mut pixels = vec![background.unwrap_or(0); count];
        for (x, y, glyph_width, glyph_height, coverage) in placed {
            for row in 0..glyph_height { for column in 0..glyph_width {
                if coverage[row * glyph_width + column] == 0 { continue; }
                let dest = &mut pixels[(y - bounds[1] + row as i64) as usize * width + (x - bounds[0] + column as i64) as usize];
                *dest = match background { Some(_) => blend(foreground, *dest, u32::from(COVERED)), None => 0xff00_0000 | foreground & 0x00ff_ffff };
            } }
        }
        let x = i32::try_from(bounds[0]).map_err(|_| RasterError::TooLarge)?;
        let y = i32::try_from(bounds[1]).map_err(|_| RasterError::TooLarge)?;
        Ok((x, y, RasterSurface { width: width as u32, height: height as u32, pixels }))
    }
}

#[cfg(test)]
#[path = "tests/raster_bitmap.rs"]
mod tests;
