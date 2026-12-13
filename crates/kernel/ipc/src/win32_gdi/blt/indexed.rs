//! Bulk conversion samples the centers of the RGB555 cells. Indexed
//! sources retain their palette colors, and identical formats copy raw words.
use super::super::dc_lease::DcRaster;
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::win32_gdi) enum SourcePixels { Direct, Palette, Stored }

impl SourcePixels {
    pub(in crate::win32_gdi) fn from_depth(depth: u32) -> Self {
        if depth <= 8 { Self::Palette } else { Self::Direct }
    }
}

const CELL_COUNT: usize = 1 << 15;
const CELL_MIDPOINT: u32 = 0x0004_0404;
const CELL_MASK: u32 = 0x00f8_f8f8;

/// Scope the cache to one draw so palette changes are visible immediately.
/// Each entry stores index + 1, leaving zero for a cell not yet sampled.
pub(in crate::win32_gdi) struct PaletteLookup {
    enabled: bool,
    cells: Vec<u16>,
}

impl PaletteLookup {
    pub(in crate::win32_gdi) fn new(enabled: bool, left: i32, top: i32, right: i32, bottom: i32) -> Self {
        let mut cells = Vec::new();
        if enabled && right > left && bottom > top {
            let area = u64::from(right.abs_diff(left)) * u64::from(bottom.abs_diff(top));
            // Small draws and allocation pressure use the identical conversion
            // directly, without initializing a 64 KiB table.
            if area >= 1024 && cells.try_reserve_exact(CELL_COUNT).is_ok() {
                cells.resize(CELL_COUNT, 0);
            }
        }
        Self { enabled, cells }
    }

    pub(super) fn encode(&mut self, target: &DcRaster<'_>, rgb: u32) -> u32 {
        self.map(rgb, |color| target.pixel_value(color))
    }

    /// Reuse the same cell quantization before a pattern acquires the
    /// mutable destination raster. # C: O(palette) on miss, O(1) on hit
    pub(in crate::win32_gdi) fn map(&mut self, rgb: u32, encode: impl Fn(u32) -> u32) -> u32 {
        if !self.enabled { return encode(rgb); }
        let center = (rgb & CELL_MASK) | CELL_MIDPOINT;
        if self.cells.is_empty() { return encode(center); }
        let key = ((rgb >> 9) & 0x7c00) | ((rgb >> 6) & 0x3e0) | ((rgb >> 3) & 31);
        let entry = &mut self.cells[key as usize];
        if *entry == 0 { *entry = encode(center) as u16 + 1; }
        u32::from(*entry - 1)
    }
}
