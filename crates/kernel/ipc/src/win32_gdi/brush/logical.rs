//! Logical brush record (LOGBRUSH) a brush answers an object query with.
use super::super::{GdiError, GdiManager};
use super::super::projection::ObjectQuery;
use super::super::stock::{StockDescription, StockStyle};
use super::BrushStyle;

pub const BS_SOLID: u32 = 0;
pub const BS_NULL: u32 = 1;
pub const BS_HATCHED: u32 = 2;
pub const BS_PATTERN: u32 = 3;
pub const BS_DIBPATTERN: u32 = 5;
/// LOGBRUSH on x86-64: style, colour, pointer-sized hatch.
pub const LOGBRUSH_BYTES: usize = 16;

/// The creation request after its style normalisation: a pattern brush names
/// its source bitmap, a DIB pattern brush its packed DIB pointer, and neither
/// keeps a colour.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogBrush { pub style: u32, pub color: u32, pub hatch: u64 }

/// COLORREF orders red in the low byte; canonical surfaces hold XRGB. # C: O(1)
pub fn xrgb_colorref(xrgb: u32) -> u32 { ((xrgb & 0xff) << 16) | (xrgb & 0xff00) | ((xrgb >> 16) & 0xff) }

impl LogBrush {
    /// Logical record of a brush whose style carries it whole. # C: O(1)
    pub fn of_style(style: BrushStyle) -> Self {
        match style {
            BrushStyle::Solid(xrgb) => Self { style: BS_SOLID, color: xrgb_colorref(xrgb), hatch: 0 },
            BrushStyle::Hollow => Self { style: BS_NULL, color: 0, hatch: 0 },
            BrushStyle::Hatch { style, color } => Self { style: BS_HATCHED, color: xrgb_colorref(color), hatch: u64::from(style) },
            BrushStyle::Pattern => Self { style: BS_PATTERN, color: 0, hatch: 0 },
        }
    }

    /// # C: O(1)
    pub fn bytes(&self) -> [u8; LOGBRUSH_BYTES] {
        let mut out = [0u8; LOGBRUSH_BYTES];
        out[..4].copy_from_slice(&self.style.to_le_bytes());
        out[4..8].copy_from_slice(&self.color.to_le_bytes());
        out[8..].copy_from_slice(&self.hatch.to_le_bytes());
        out
    }
}

impl GdiManager {
    /// Whether the handle names a live stock or dynamic brush. # C: O(brushes)
    pub fn is_brush(&self, handle: u32) -> bool {
        matches!(self.stock_description(handle), Some(StockDescription::Brush(_)))
            || self.brushes.iter().any(|(id, _)| *id == handle)
    }

    /// The stored logical record; the stock DC brush reports its creation
    /// colour, never the DC's current one. # C: O(brushes)
    pub fn log_brush(&self, handle: u32) -> Result<LogBrush, GdiError> {
        if let Some(StockDescription::Brush(stock)) = self.stock_description(handle) {
            return Ok(match stock.style {
                StockStyle::Null => LogBrush { style: BS_NULL, color: 0, hatch: 0 },
                StockStyle::Solid => LogBrush { style: BS_SOLID, color: xrgb_colorref(stock.color), hatch: 0 },
            });
        }
        self.brushes.iter().find(|(id, _)| *id == handle).map(|(_, brush)| brush.log).ok_or(GdiError::NoSuchObject)
    }

    /// Without a buffer the full record size; with one, at most that many
    /// bytes (a negative count is an oversized unsigned one). # C: O(brushes)
    pub fn query_brush(&self, handle: u32, count: i32, has_buffer: bool) -> Result<ObjectQuery, GdiError> {
        let mut query = ObjectQuery::empty();
        query.bytes[..LOGBRUSH_BYTES].copy_from_slice(&self.log_brush(handle)?.bytes());
        query.count = if !has_buffer || count < 0 { LOGBRUSH_BYTES } else { (count as usize).min(LOGBRUSH_BYTES) };
        Ok(query)
    }
}

#[cfg(test)]
#[path = "tests/logical.rs"]
mod tests;
