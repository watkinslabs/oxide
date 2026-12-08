//! Pattern brushes created with `DIB_PAL_COLORS`: the colour table is a list of
//! palette indices, resolved against the palette selected into the device
//! context each time the brush paints, so a later palette selection recolours
//! the same brush.
use alloc::vec::Vec;
use super::{dib_stride, BitmapPattern, DibHeader, GdiError, GdiManager, Rgb};
use super::super::brush::{LogBrush, BS_DIBPATTERN};
use super::super::palette::PaletteEntry;

impl BitmapPattern {
    /// A palette-index pattern from one packed DIB's indices and bits, stored
    /// top-down. Only an indexed depth carries a colour table. # C: O(bits)
    pub fn from_pal_dib(header: &DibHeader, indices: &[u16], bits: &[u8]) -> Option<Self> {
        let bpp = u32::from(header.bit_count);
        if !super::pixels::is_indexed(bpp) || indices.is_empty() { return None; }
        let stride = dib_stride(header.width, bpp)?;
        let height = header.height.checked_abs()?;
        let row = usize::try_from(stride).ok()?;
        let len = row.checked_mul(height as usize)?;
        if bits.len() < len { return None; }
        let mut stored = Vec::new();
        stored.try_reserve_exact(len).ok()?;
        for y in 0..height as usize {
            let source = if header.top_down() { y } else { height as usize - 1 - y };
            stored.extend_from_slice(&bits[source * row..source * row + row]);
        }
        let mut pal = Vec::new();
        pal.try_reserve_exact(indices.len()).ok()?;
        pal.extend_from_slice(indices);
        Some(Self { width: header.width, height, bpp, stride, bits: stored, table: Vec::new(), pal })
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
        Some(Self { width: self.width, height: self.height, bpp: self.bpp, stride: self.stride, bits, table, pal: Vec::new() })
    }
}

impl GdiManager {
    /// A `DIB_PAL_COLORS` pattern brush keeps its palette indices; its logical
    /// record names the caller's packed DIB. # C: O(bits)
    pub fn create_pal_dib_pattern_brush(&mut self, header: &DibHeader, indices: &[u16], bits: &[u8], packed_dib: u64) -> Result<u32, GdiError> {
        let pattern = BitmapPattern::from_pal_dib(header, indices, bits).ok_or(GdiError::InvalidDimensions)?;
        self.push_pattern_brush(pattern, LogBrush { style: BS_DIBPATTERN, color: 0, hatch: packed_dib })
    }

    /// The pattern a brush paints with in one device context: palette indices
    /// resolve through the context's selected palette. # C: O(brushes + palette + pattern)
    pub fn realized_pattern(&self, dc: u32, brush: u32) -> Result<Option<BitmapPattern>, GdiError> {
        let Some(pattern) = self.brush_pattern(brush) else { return Ok(None); };
        if pattern.pal.is_empty() { return Ok(Some(pattern.clone())); }
        let palette = self.dc_palette(dc)?;
        let count = self.palette_count(palette).ok_or(GdiError::NoSuchObject)?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(count as usize).map_err(|_| GdiError::HandleLimit)?;
        entries.resize(count as usize, PaletteEntry { red: 0, green: 0, blue: 0, flags: 0 });
        let copied = self.get_palette_entries(palette, 0, count, &mut entries);
        entries.truncate(copied as usize);
        pattern.through_palette(&entries).map(Some).ok_or(GdiError::NoSuchObject)
    }
}

#[cfg(test)]
#[path = "../tests/pal_pattern.rs"]
mod tests;
