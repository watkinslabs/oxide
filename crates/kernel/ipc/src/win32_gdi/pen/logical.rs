//! Logical pen record a pen answers an object query with: LOGPEN for a pen
//! made by the plain constructor, EXTLOGPEN for an extended one.
use super::super::{GdiError, GdiManager};
use super::super::projection::ObjectQuery;
use super::super::stock::{StockDescription, StockStyle};
use super::super::brush::xrgb_colorref;
use super::{ext::MAX_STYLE_ENTRIES, PS_NULL, PS_SOLID, BS_SOLID};

/// Extended handle type of a pen made by the extended constructor.
pub const TYPE_EXTPEN: u32 = 0x50_0000;
/// LOGPEN: style, POINT width, colour.
pub const LOGPEN_BYTES: usize = 16;
/// EXTLOGPEN on x86-64 up to its first style entry: style, width, brush
/// style, colour, pointer-sized hatch, entry count.
const EXTLOGPEN_HEAD: usize = 28;
/// EXTLOGPEN with its one declared style entry.
pub const EXTLOGPEN_BYTES: usize = EXTLOGPEN_HEAD + 4;
const PS_STYLE_MASK: u32 = 0x0f;

/// The pen exactly as created: full style word (type, cap, join), unsigned
/// width, brush description and user dash entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PenLog {
    pub style: u32, pub width: u32, pub brush_style: u32, pub color: u32, pub hatch: u64,
    pub entries: [u32; MAX_STYLE_ENTRIES], pub count: u8, pub ext: bool,
}

impl PenLog {
    /// Plain constructor record: a null pen is one unit wide with no colour.
    /// # C: O(1)
    pub fn plain(style: u32, width: u32, xrgb: u32) -> Self {
        let (width, color) = if style == PS_NULL { (1, 0) } else { (width, xrgb_colorref(xrgb)) };
        Self { style, width, brush_style: BS_SOLID, color, hatch: 0, entries: [0; MAX_STYLE_ENTRIES], count: 0, ext: false }
    }

    /// Bytes of the EXTLOGPEN form; its size counts the entries actually held,
    /// not the one the declaration carries. # C: O(N_entries)
    fn ext_bytes(&self, out: &mut [u8]) -> usize {
        for (offset, value) in [(0, self.style), (4, self.width), (8, self.brush_style), (12, self.color)] {
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        out[16..24].copy_from_slice(&self.hatch.to_le_bytes());
        out[24..28].copy_from_slice(&u32::from(self.count).to_le_bytes());
        for (index, entry) in self.entries.iter().take(usize::from(self.count)).enumerate() {
            out[EXTLOGPEN_HEAD + 4 * index..EXTLOGPEN_HEAD + 4 * index + 4].copy_from_slice(&entry.to_le_bytes());
        }
        EXTLOGPEN_HEAD + 4 * usize::from(self.count)
    }
}

impl GdiManager {
    /// Whether the handle names a live stock or dynamic pen. # C: O(pens)
    pub fn is_pen(&self, handle: u32) -> bool {
        matches!(self.stock_description(handle), Some(StockDescription::Pen(_)))
            || self.pens.iter().any(|(id, _)| *id == handle)
    }

    /// Stored logical record; the stock DC pen reports its creation colour.
    /// # C: O(pens)
    pub fn pen_log(&self, handle: u32) -> Result<PenLog, GdiError> {
        if let Some(StockDescription::Pen(stock)) = self.stock_description(handle) {
            let style = if stock.style == StockStyle::Null { PS_NULL } else { PS_SOLID };
            return Ok(PenLog::plain(style, stock.width as u32, stock.color));
        }
        self.pens.iter().find(|(id, _)| *id == handle).map(|(_, record)| record.pen.log).ok_or(GdiError::NoSuchObject)
    }

    /// A plain pen answers LOGPEN only into a buffer that holds one, except a
    /// null pen asked for exactly an EXTLOGPEN, which gets that form with a
    /// zero width. An extended pen answers its whole EXTLOGPEN or nothing.
    /// # C: O(pens + N_entries)
    pub fn query_pen(&self, handle: u32, count: i32, has_buffer: bool) -> Result<ObjectQuery, GdiError> {
        let log = self.pen_log(handle)?;
        let mut query = ObjectQuery::empty();
        let room = if count < 0 { usize::MAX } else { count as usize };
        if log.ext {
            let size = log.ext_bytes(&mut query.bytes);
            if !has_buffer || room >= size { query.count = size; }
            return Ok(query);
        }
        if !has_buffer { query.count = LOGPEN_BYTES; return Ok(query); }
        if room < LOGPEN_BYTES { return Ok(query); }
        if log.style & PS_STYLE_MASK == PS_NULL && room == EXTLOGPEN_BYTES {
            query.count = PenLog { width: 0, ..log }.ext_bytes(&mut query.bytes).max(EXTLOGPEN_BYTES);
            return Ok(query);
        }
        for (offset, value) in [(0, log.style), (4, log.width), (8, 0), (12, log.color)] {
            query.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        query.count = LOGPEN_BYTES;
        Ok(query)
    }
}

#[cfg(test)]
#[path = "tests/logical.rs"]
mod tests;
