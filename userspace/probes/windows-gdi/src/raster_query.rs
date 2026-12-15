use super::{Outline, RasterError};

/// One rasterized glyph: whole-pixel placement, size, advance and coverage.
pub struct GlyphRaster {
    pub left: i32, pub bottom: i32, pub width: usize, pub height: usize,
    pub advance: i32, pub coverage: Vec<u8>,
}

impl Outline {
    /// Supported character codes of the selected resource, ascending. # C: O(chars log chars)
    pub fn character_codes(&self) -> Vec<u32> {
        let mut codes: Vec<u32> = self.font.chars().keys().map(|c| *c as u32).collect();
        codes.sort_unstable();
        codes
    }

    /// Glyph identifier for one character code, zero when unsupported. # C: O(1)
    pub fn glyph_for(&self, code: u32) -> u16 {
        char::from_u32(code).map(|c| self.font.lookup_glyph_index(c)).unwrap_or(0)
    }

    /// Number of glyph identifiers the selected resource defines. # C: O(1)
    pub fn glyph_count(&self) -> u16 { self.font.glyph_count() }

    /// Design units per em of the selected resource. # C: O(1)
    pub fn design_units_per_em(&self) -> f32 { self.font.units_per_em() }

    /// Raster em size this realization was built at. # C: O(1)
    pub fn pixel_size(&self) -> f32 { self.size }

    /// Horizontal scale applied to advances by a logical average width. # C: O(1)
    pub fn width_scale(&self) -> f32 { self.width_scale }

    /// Rasterize one glyph at the realized size, scaled horizontally by the
    /// logical width exactly as drawing and the glyph's ABC widths scale it.
    /// # C: O(pixels)
    pub fn glyph_raster(&self, glyph: u16) -> Result<GlyphRaster, RasterError> {
        if glyph >= self.font.glyph_count() { return Err(RasterError::InvalidFont); }
        let (metrics, source) = self.font.rasterize_indexed(glyph, self.size);
        if source.len() != metrics.width * metrics.height { return Err(RasterError::InvalidFont); }
        let width = (metrics.width as f32 * self.width_scale).ceil() as usize + self.bold() as usize;
        let mut coverage = vec![0u8; width * metrics.height];
        if metrics.width != 0 {
            for row in 0..metrics.height { for col in 0..width {
                let column = (((col as f32 + 0.5) / self.width_scale) as usize).min(metrics.width - 1);
                let value = source[row * metrics.width + column];
                coverage[row * width + col] = if self.simulations.bold && col > 0 {
                    value.max(coverage[row * width + col - 1])
                } else { value };
            } }
        }
        Ok(GlyphRaster { left: (metrics.xmin as f32 * self.width_scale).round() as i32, bottom: metrics.ymin, width,
            height: metrics.height, advance: self.advance(glyph), coverage })
    }
}
