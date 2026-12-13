//! Pattern brushes copied from a caller's packed DIB: the brush keeps its own
//! copy of header, colour table and bits in the image's declared row order;
//! no bitmap object stands between. `DIB_PAL_COLORS` patterns live in
//! `pal_pattern.rs`; this owner takes `DIB_RGB_COLORS` and `DIB_PAL_INDICES`.
use alloc::vec::Vec;
use super::{BitmapPattern, DibHeader, GdiError, GdiManager, Rgb, BI_BITFIELDS, BI_RGB, DIB_PAL_INDICES, default_masks, pixels};
use super::super::brush::{LogBrush, BS_DIBPATTERN};

/// A `DIB_PAL_INDICES` pattern is monochrome only, and its two indices are
/// black and white.
const PAL_INDICES_BPP: u16 = 1;
const PAL_INDICES_TABLE: [Rgb; 2] = [Rgb { red: 0, green: 0, blue: 0 }, Rgb { red: 0xff, green: 0xff, blue: 0xff }];

impl BitmapPattern {
    /// Admission follows the brush's header sanitising: a usage past
    /// `DIB_PAL_INDICES` is refused, compressed rows are refused, and palette
    /// indices need an uncompressed monochrome image. Indexed depths take the
    /// caller's colours zero-padded to the depth's range; direct depths decode
    /// with the header's masks. # C: O(bits + table)
    pub fn from_dib(header: &DibHeader, usage: u32, table: &[Rgb], masks: [u32; 3], bits: &[u8]) -> Option<Self> {
        if usage > DIB_PAL_INDICES || !header.is_valid(false) { return None; }
        if usage == DIB_PAL_INDICES && (header.bit_count != PAL_INDICES_BPP || header.compression != BI_RGB) { return None; }
        let bpp = u32::from(header.bit_count);
        let rows = header.rows()?;
        let len = usize::try_from(rows.stride).ok()?.checked_mul(rows.height as usize)?;
        let image = bits.get(..len)?;
        let mut stored = Vec::new();
        stored.try_reserve_exact(len).ok()?;
        stored.extend_from_slice(image);
        let mut colors = Vec::new();
        if pixels::is_indexed(bpp) {
            let source: &[Rgb] = if usage == DIB_PAL_INDICES { &PAL_INDICES_TABLE } else { table };
            let entries = header.color_table_len() as usize;
            colors.try_reserve_exact(entries).ok()?;
            for index in 0..entries { colors.push(source.get(index).copied().unwrap_or_default()); }
        }
        let masks = if header.compression == BI_BITFIELDS { masks } else { default_masks(bpp) };
        Some(Self { format: super::PatternFormat::dib(header, usage), width: header.width, height: rows.height, bpp, rows, bits: stored, table: colors, masks, pal: Vec::new() })
    }
}

impl GdiManager {
    /// A DIB pattern brush whose logical record names the caller's packed DIB.
    /// # C: O(bits + table)
    pub fn create_dib_pattern_brush(&mut self, header: &DibHeader, usage: u32, table: &[Rgb], masks: [u32; 3],
        bits: &[u8], packed_dib: u64) -> Result<u32, GdiError> {
        let pattern = BitmapPattern::from_dib(header, usage, table, masks, bits).ok_or(GdiError::InvalidDimensions)?;
        self.create_owned_dib_brush(pattern, packed_dib)
    }

    /// Publish the snapshot after all user reads have completed. # C: O(brushes)
    pub fn create_owned_dib_brush(&mut self, pattern: BitmapPattern, packed_dib: u64) -> Result<u32, GdiError> {
        self.push_pattern_brush(pattern, LogBrush { style: BS_DIBPATTERN, color: 0, hatch: packed_dib })
    }
}

#[cfg(test)]
#[path = "../tests/dib_pattern.rs"]
mod tests;
