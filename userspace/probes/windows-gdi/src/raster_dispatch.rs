//! Every realization query answered by the face kind that holds it: an
//! outline face from its glyph outlines, a bitmap face from its cells.
use super::{RasterFont, Kind, RasterError, RasterSurface, FontMeasurement, GlyphRaster};

impl RasterFont {
    /// Rasterize caller glyph IDs or UTF-16 with signed paired placement, retaining tile origin.
    /// # C: O(N_text + pixels)
    pub fn rasterize_positioned(&self, text: &[u16], advances: Option<&[i32]>, flags: u32,
        foreground: u32, background: Option<u32>) -> Result<(i32, i32, RasterSurface), RasterError> {
        self.positioned(text, advances, flags, background.unwrap_or(0), |old, coverage| {
            let alpha = u32::from(coverage);
            match background {
                Some(_) => super::blend(foreground, old, alpha),
                None => (alpha + ((old >> 24) * (255 - alpha) + 127) / 255) << 24 | foreground & 0xffffff,
            }
        })
    }

    /// Keep coverage separate from ink until the destination format is known.
    /// # C: O(N_text + pixels)
    pub fn rasterize_coverage(&self, text: &[u16], advances: Option<&[i32]>, flags: u32, quality: u8)
        -> Result<(i32, i32, RasterSurface<u8>), RasterError> {
        use syscall::nt_native_gdi::{NONANTIALIASED_QUALITY, MONO_THRESHOLD};
        if quality == NONANTIALIASED_QUALITY {
            // Union the individual binary outlines. Repeated glyphs at the
            // same position must never darken a sub-threshold edge.
            return self.positioned(text, advances, flags, 0u8, |old, coverage| {
                if coverage >= MONO_THRESHOLD { 255 } else { old }
            });
        }
        self.positioned(text, advances, flags, 0u8, |old, coverage| {
            let alpha = u32::from(coverage);
            (alpha + (u32::from(old) * (255 - alpha) + 127) / 255) as u8
        })
    }

    fn positioned<T: Copy>(&self, text: &[u16], advances: Option<&[i32]>, flags: u32,
        blank: T, paint: impl Fn(T, u8) -> T) -> Result<(i32, i32, RasterSurface<T>), RasterError> {
        match &self.kind {
            Kind::Outline(o) => o.positioned(text, advances, flags, blank, paint),
            Kind::Bitmap(b) => b.positioned(text, advances, flags, blank, paint),
        }
    }

    /// Measure selected glyph IDs without Unicode decoding. # C: O(N_glyphs)
    pub fn measure_glyphs(&self, glyphs: &[u16], max_extent: i32) -> Result<FontMeasurement, RasterError> {
        match &self.kind { Kind::Outline(o) => o.measure_glyphs(glyphs, max_extent), Kind::Bitmap(b) => b.measure_glyphs(glyphs, max_extent) }
    }

    /// Measure exactly the advances this realization draws with. # C: O(N_units)
    pub fn measure_utf16(&self, text: &[u16], max_extent: i32) -> Result<FontMeasurement, RasterError> {
        match &self.kind { Kind::Outline(o) => o.measure_utf16(text, max_extent), Kind::Bitmap(b) => b.measure_utf16(text, max_extent) }
    }

    /// One character's own advance in sub-pixel units of `scale`. # C: O(1)
    pub fn scaled_advance(&self, character: char, scale: i32) -> u16 {
        match &self.kind { Kind::Outline(o) => o.scaled_advance(character, scale), Kind::Bitmap(b) => b.scaled_advance(character, scale) }
    }

    /// Supported character codes, ascending. # C: O(chars log chars)
    pub fn character_codes(&self) -> Vec<u32> {
        match &self.kind { Kind::Outline(o) => o.character_codes(), Kind::Bitmap(b) => b.character_codes() }
    }

    /// Glyph identifier for one character code, zero when unsupported. # C: O(1)
    pub fn glyph_for(&self, code: u32) -> u16 {
        match &self.kind { Kind::Outline(o) => o.glyph_for(code), Kind::Bitmap(b) => b.glyph_for(code) }
    }

    pub fn vertical_glyph(&self, glyph: u16) -> u16 {
        match &self.kind { Kind::Outline(o) if o.vertical => o.sfnt.as_deref().map_or(glyph, |sfnt| sfnt.vertical_glyph(glyph)), _ => glyph }
    }

    /// Number of glyph identifiers the face defines. # C: O(1)
    pub fn glyph_count(&self) -> u16 {
        match &self.kind { Kind::Outline(o) => o.glyph_count(), Kind::Bitmap(b) => b.glyph_count() }
    }

    /// Design units per em of an outline face; a bitmap face has none (0). # C: O(1)
    pub fn design_units_per_em(&self) -> f32 {
        match &self.kind { Kind::Outline(o) => o.design_units_per_em(), Kind::Bitmap(_) => 0.0 }
    }

    /// Raster em size of an outline realization; a bitmap face's cell height. # C: O(1)
    pub fn pixel_size(&self) -> f32 {
        match &self.kind { Kind::Outline(o) => o.pixel_size(), Kind::Bitmap(b) => b.cell_height() as f32 }
    }

    /// Horizontal scale applied to advances by a logical average width. # C: O(1)
    pub fn width_scale(&self) -> f32 {
        match &self.kind { Kind::Outline(o) => o.width_scale(), Kind::Bitmap(_) => 1.0 }
    }

    /// Rasterize one glyph at the realized size. # C: O(pixels)
    pub fn glyph_raster(&self, glyph: u16) -> Result<GlyphRaster, RasterError> {
        match &self.kind { Kind::Outline(o) => o.glyph_raster(glyph), Kind::Bitmap(b) => b.glyph_raster(glyph) }
    }

    /// Design units scaled to this outline realization; a bitmap face has no design units (0). # C: O(1)
    pub fn scale_design_units(&self, value: i32, horizontal: bool) -> i32 {
        match &self.kind { Kind::Outline(o) => o.scale_design_units(value, horizontal), Kind::Bitmap(_) => 0 }
    }

    /// Map WCHAR units independently; preserve the missing glyph marker and the real default glyph. # C: O(N_units)
    pub fn glyph_indices(&self, text: &[u16], default: u16, mark_missing: bool) -> Vec<u16> {
        match &self.kind { Kind::Outline(o) => o.glyph_indices(text, default, mark_missing),
            Kind::Bitmap(b) => b.glyph_indices(text, b.default_glyph(), mark_missing) }
    }

    /// Integer ABC of one glyph index. # C: O(1)
    pub fn glyph_abc(&self, glyph: u16) -> Result<[i32; 3], RasterError> {
        match &self.kind { Kind::Outline(o) => o.glyph_abc(glyph), Kind::Bitmap(b) => b.glyph_abc(glyph) }
    }
}
