use super::{Outline, RasterError};
use crate::sfnt::{mul_div, mul_fix, Sfnt, FIXED_ONE};

/// `tmWeight` of a synthesized bold realization.
const FW_BOLD: i64 = 700;
/// `tmDigitizedAspectX`/`Y` of every outline realization.
const ASPECT: i64 = 96;
/// `tmItalic` of an italic realization.
const ITALIC: u8 = 0xff;
const SPACE: u16 = 0x20;
/// A face whose first character lies in the private symbol block, or that
/// carries a symbol encoding, spans characters 0 through this one.
const SYMBOL_FIRST: u16 = 0xf000;
const SYMBOL_END: u16 = 0xf100;
const SYMBOL_LAST: u16 = 0xf0ff;

/// Round half up, as every transformed GDI coordinate rounds. # C: O(1)
fn gdi_round(value: f64) -> i64 { (value + 0.5).floor() as i64 }

pub struct FontMeasurement { pub width: i32, pub height: i32, pub fit: u32, pub cumulative: Vec<i32> }

impl Outline {
    pub(super) fn bold(&self) -> i32 { i32::from(self.simulations.bold) }

    /// One glyph's advance in whole pixels: its advance at the em size
    /// rounded to the pixel grid, then scaled by the logical width and
    /// rounded again. Measurement, character widths, ABC widths and drawing
    /// all advance by this one number. # C: O(1)
    pub(super) fn advance(&self, glyph: u16) -> i32 {
        let base = self.font.metrics_indexed(glyph, self.size).advance_width.round();
        let advance = (base * self.width_scale).round() + self.bold() as f32;
        if advance.is_finite() && advance.abs() < i32::MAX as f32 { advance as i32 } else { 0 }
    }

    /// Measure selected glyph IDs without Unicode decoding or a second font realization.
    pub fn measure_glyphs(&self, glyphs: &[u16], max_extent: i32) -> Result<FontMeasurement, RasterError> {
        if glyphs.iter().any(|glyph| *glyph >= self.font.glyph_count()) { return Err(RasterError::InvalidFont); }
        self.measure_run(glyphs.iter().map(|glyph| (*glyph, 1)), glyphs.len(), max_extent)
    }

    fn measure_run(&self, glyphs: impl Iterator<Item = (u16, usize)>, units: usize, max_extent: i32) -> Result<FontMeasurement, RasterError> {
        let mut cumulative = Vec::with_capacity(units);
        let mut advance = 0i32;
        for (glyph, count) in glyphs {
            advance = advance.checked_add(self.advance(glyph)).filter(|total| *total >= 0).ok_or(RasterError::TooLarge)?;
            for _ in 0..count { cumulative.push(advance); }
        }
        let fit = cumulative.iter().take_while(|p| **p as u32 <= max_extent as u32).count() as u32;
        let height = if units == 0 { 0 } else { self.cell_height()? };
        Ok(FontMeasurement { width: cumulative.last().copied().unwrap_or(0), height, fit, cumulative })
    }

    /// One character's own advance, in the sub-pixel units a caller quotes
    /// them in: the whole-pixel advance a run measures with, so a run summed
    /// from these and the run measured whole agree.
    pub fn scaled_advance(&self, character: char, scale: i32) -> u16 {
        let advance = i64::from(self.advance(self.font.lookup_glyph_index(character))) * i64::from(scale);
        u16::try_from(advance.max(0)).unwrap_or(u16::MAX)
    }

    /// Measure exactly the unkerned glyph advances consumed by this renderer.
    pub fn measure_utf16(&self, text: &[u16], max_extent: i32) -> Result<FontMeasurement, RasterError> {
        let glyphs = char::decode_utf16(text.iter().copied()).map(|decoded| {
            let character = decoded.unwrap_or(char::REPLACEMENT_CHARACTER);
            (self.font.lookup_glyph_index(character), character.len_utf16())
        });
        self.measure_run(glyphs, text.len(), max_extent)
    }

    /// Cell height: `tmHeight`. # C: O(1)
    pub(super) fn cell_height(&self) -> Result<i32, RasterError> {
        let tm = self.text_metrics_w()?;
        Ok(i32::from_le_bytes([tm[0], tm[1], tm[2], tm[3]]))
    }

    /// Baseline offset from the cell top: `tmAscent`. # C: O(1)
    pub(super) fn ascent(&self) -> Result<i32, RasterError> {
        let tm = self.text_metrics_w()?;
        Ok(i32::from_le_bytes([tm[4], tm[5], tm[6], tm[7]]))
    }

    /// The face's average character width at this size, before any
    /// logical width or simulation: `xAvgCharWidth` scaled, at least 1.
    pub(super) fn average_width(&self) -> Result<i32, RasterError> {
        let sfnt = self.sfnt.as_deref().ok_or(RasterError::InvalidFont)?;
        Ok(i32::try_from(mul_fix(sfnt.avg_width, self.em_scale(sfnt)).max(1)).map_err(|_| RasterError::TooLarge)?)
    }

    fn em_scale(&self, sfnt: &Sfnt) -> i64 { mul_div(self.ppem(), FIXED_ONE, sfnt.em) }

    fn ppem(&self) -> i64 { self.sized.map(|sized| sized.ppem).unwrap_or(self.size.round() as i64) }

    /// Serialize the complete TEXTMETRICW record of this realization from
    /// the face's Windows metrics: cell from the `VDMX` record or
    /// the scaled Windows ascent and descent, average and maximum widths
    /// from the average width and the font box, weight and slant from the
    /// face unless synthesized, and the logical width's horizontal scale.
    pub fn text_metrics_w(&self) -> Result<[u8; 60], RasterError> {
        let sfnt = self.sfnt.as_deref().ok_or(RasterError::InvalidFont)?;
        let scale = self.em_scale(sfnt);
        let (cell_ascent, cell_descent) = sfnt.cell();
        let (ascent, descent, internal) = match self.sized.and_then(|sized| sized.vdmx) {
            Some((y_max, y_min)) => (y_max, -y_min, y_max - y_min - self.ppem()),
            None => (mul_fix(cell_ascent, scale), mul_fix(cell_descent, scale), mul_fix(cell_ascent + cell_descent - sfnt.em, scale)),
        };
        let height = ascent + descent;
        let external = mul_fix(sfnt.line_gap - ((cell_ascent + cell_descent) - (sfnt.hhea_ascender - sfnt.hhea_descender)), scale).max(0);
        let natural = mul_fix(sfnt.avg_width, scale).max(1);
        let mut average = natural;
        let mut maximum = mul_fix(sfnt.x_max - sfnt.x_min, scale);
        let bold = self.simulations.bold;
        if bold { average += 1; maximum += 1; }
        // A logical width scales both widths by its ratio to the natural one.
        if self.width != 0 {
            let ratio = f64::from(self.width) / natural as f64;
            average = gdi_round(average as f64 * ratio);
            maximum = gdi_round(maximum as f64 * ratio);
        }
        let weight = if bold { FW_BOLD } else { sfnt.weight };
        let (first, last, break_char) = if sfnt.symbol || (SYMBOL_FIRST..SYMBOL_END).contains(&sfnt.first_char) {
            (0, SYMBOL_LAST, SPACE)
        } else {
            let first = sfnt.first_char;
            let break_char = if first <= 1 { first + 2 } else if first > 0xff { SPACE } else { first };
            (first, sfnt.last_char, break_char)
        };
        let mut bytes = [0u8; 60];
        for (index, value) in [height, ascent, descent, internal, external, average, maximum, weight, 0, ASPECT, ASPECT]
            .into_iter().enumerate() {
            let value = i32::try_from(value).map_err(|_| RasterError::TooLarge)?;
            bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (index, value) in [first, last, break_char.wrapping_sub(1), break_char].into_iter().enumerate() {
            bytes[44 + index * 2..46 + index * 2].copy_from_slice(&value.to_le_bytes());
        }
        bytes[52] = if self.simulations.italic || sfnt.italic { ITALIC } else { 0 };
        // Pitch, family and charset are the realized face's: the caller's identity.
        Ok(bytes)
    }
}
