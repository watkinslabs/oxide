//! Pattern brushes created with `DIB_PAL_COLORS`: the colour table is a list of
//! palette indices, resolved against the palette selected into the device
//! context each time the brush paints, so a later palette selection recolours
//! the same brush.
use alloc::vec::Vec;
use super::{BitmapPattern, DibHeader, GdiError, GdiManager, Rgb};
use super::super::palette::PaletteEntry;

impl BitmapPattern {
    /// A palette-index pattern from one packed DIB's indices and bits, kept in
    /// the header's row order. Only an indexed depth carries a colour table.
    /// # C: O(bits)
    pub fn from_pal_dib(header: &DibHeader, indices: &[u16], bits: &[u8]) -> Option<Self> {
        let bpp = u32::from(header.bit_count);
        if !super::pixels::is_indexed(bpp) || indices.is_empty() { return None; }
        let rows = header.rows()?;
        let len = usize::try_from(rows.stride).ok()?.checked_mul(rows.height as usize)?;
        if bits.len() < len { return None; }
        let mut stored = Vec::new();
        stored.try_reserve_exact(len).ok()?;
        stored.extend_from_slice(&bits[..len]);
        let mut pal = Vec::new();
        pal.try_reserve_exact(indices.len()).ok()?;
        pal.extend_from_slice(indices);
        Some(Self { format: super::PatternFormat::dib(header, super::DIB_PAL_COLORS), width: header.width, height: rows.height, bpp, rows, bits: stored, table: Vec::new(), masks: [0; 3], pal })
    }

    /// The pattern with its colour table taken from `entries`, each index
    /// wrapping modulo the palette size; any other pattern as it is. None
    /// when an index pattern meets an empty palette. # C: O(bits + table)
    pub fn through_palette(&self, entries: &[PaletteEntry]) -> Option<Self> {
        if self.pal.is_empty() { return Some(self.clone()); }
        if entries.is_empty() { return None; }
        let mut table = Vec::new();
        table.try_reserve_exact(self.pal.len()).ok()?;
        for index in &self.pal {
            let entry = entries[usize::from(*index) % entries.len()];
            table.push(Rgb { red: entry.red, green: entry.green, blue: entry.blue });
        }
        let mut bits = Vec::new();
        bits.try_reserve_exact(self.bits.len()).ok()?;
        bits.extend_from_slice(&self.bits);
        let mut format = self.format; format.usage = super::DIB_RGB_COLORS;
        Some(Self { format, width: self.width, height: self.height, bpp: self.bpp, rows: self.rows, bits, table, masks: self.masks, pal: Vec::new() })
    }
}

impl GdiManager {
    /// A `DIB_PAL_COLORS` pattern brush keeps its palette indices; its logical
    /// record names the caller's packed DIB. # C: O(bits)
    pub fn create_pal_dib_pattern_brush(&mut self, header: &DibHeader, indices: &[u16], bits: &[u8], packed_dib: u64) -> Result<u32, GdiError> {
        let pattern = BitmapPattern::from_pal_dib(header, indices, bits).ok_or(GdiError::InvalidDimensions)?;
        self.create_owned_dib_brush(pattern, packed_dib)
    }

    /// The pattern a brush paints with in one device context: palette indices
    /// resolve through the context's selected palette. # C: O(brushes + palette + pattern)
    pub fn realized_pattern(&self, dc: u32, brush: u32) -> Result<Option<BitmapPattern>, GdiError> {
        self.brush_pattern(brush).map(|pattern|
            self.palette_pattern(dc, pattern).map(|value| value.into_owned())).transpose()
    }

    /// Borrow non-indexed patterns during drawing. # C: O(palette + pattern) for indices, O(1) otherwise
    pub(in crate::win32_gdi) fn palette_pattern<'a>(&self, dc: u32, pattern: &'a BitmapPattern)
        -> Result<alloc::borrow::Cow<'a, BitmapPattern>, GdiError> {
        if pattern.pal.is_empty() { return Ok(alloc::borrow::Cow::Borrowed(pattern)); }
        let palette = self.dc_palette(dc)?;
        let count = self.palette_count(palette).ok_or(GdiError::NoSuchObject)?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(count as usize).map_err(|_| GdiError::HandleLimit)?;
        entries.resize(count as usize, PaletteEntry { red: 0, green: 0, blue: 0, flags: 0 });
        let copied = self.get_palette_entries(palette, 0, count, &mut entries);
        entries.truncate(copied as usize);
        pattern.through_palette(&entries).map(alloc::borrow::Cow::Owned).ok_or(GdiError::NoSuchObject)
    }
}

#[cfg(test)]
#[path = "../tests/pal_pattern.rs"]
mod tests;
