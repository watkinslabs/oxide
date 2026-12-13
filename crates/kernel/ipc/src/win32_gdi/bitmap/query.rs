//! BITMAP and DIBSECTION records an object query answers for a bitmap; 31fk§4.
//! Layouts are the 64-bit ones the syscall ABI carries: pointer and handle
//! members are eight bytes, naturally aligned.
use super::{Bitmap, GdiError, GdiManager, BI_BITFIELDS, INFO_HEADER_BYTES};
use super::super::{ObjectQuery, DEFAULT_BITMAP_HANDLE};

pub const BITMAP_BYTES: usize = 32;
pub const DIBSECTION_BYTES: usize = 104;
const BM_WIDTH: usize = 4;
const BM_HEIGHT: usize = 8;
const BM_WIDTH_BYTES: usize = 12;
const BM_PLANES: usize = 16;
const BM_BITS_PIXEL: usize = 18;
const BM_BITS: usize = 24;
/// The info header follows the BITMAP, then the three channel masks; the
/// section handle and offset close the record.
const DS_BMIH: usize = BITMAP_BYTES;
const DS_BITFIELDS: usize = DS_BMIH + INFO_HEADER_BYTES as usize;
const DS_SECTION: usize = 88;
const DS_OFFSET: usize = DS_SECTION + 8;
/// The stock bitmap is one monochrome pixel with a two-byte caller row.
const STOCK_EXTENT: i32 = 1;
const STOCK_WIDTH_BYTES: i32 = 2;

fn put32(bytes: &mut [u8], at: usize, value: u32) { bytes[at..at + 4].copy_from_slice(&value.to_le_bytes()); }
fn put16(bytes: &mut [u8], at: usize, value: u16) { bytes[at..at + 2].copy_from_slice(&value.to_le_bytes()); }

/// One BITMAP record: type zero, extents, caller row bytes, planes, depth and
/// the bits address. # C: O(1)
fn bitmap_record(bytes: &mut [u8], width: i32, height: i32, width_bytes: i32, planes: u32, bpp: u32, bits: u64) {
    put32(bytes, BM_WIDTH, width as u32);
    put32(bytes, BM_HEIGHT, height as u32);
    put32(bytes, BM_WIDTH_BYTES, width_bytes as u32);
    put16(bytes, BM_PLANES, planes as u16);
    put16(bytes, BM_BITS_PIXEL, bpp as u16);
    bytes[BM_BITS..BM_BITS + 8].copy_from_slice(&bits.to_le_bytes());
}

impl Bitmap {
    /// A device-dependent bitmap answers only a BITMAP, with no bits address.
    /// A DIB section answers a DIBSECTION when the buffer holds one and a
    /// BITMAP when it holds only that; either carries the mapped bits address
    /// and the 32-bit-aligned row width. A missing buffer asks for the BITMAP
    /// size whatever the object. A buffer too small for a BITMAP answers zero.
    /// # C: O(1)
    pub fn object_record(&self, count: i32, has_buffer: bool) -> ObjectQuery {
        let mut query = ObjectQuery::empty();
        if !has_buffer { query.count = BITMAP_BYTES; return query; }
        let count = usize::try_from(count).unwrap_or(0);
        if count < BITMAP_BYTES { return query; }
        let Some(header) = self.dib.as_ref() else {
            bitmap_record(&mut query.bytes, self.width, self.height, self.width_bytes, self.planes, self.bpp, 0);
            query.count = BITMAP_BYTES;
            return query;
        };
        bitmap_record(&mut query.bytes, self.width, self.height, self.width_bytes, self.planes, self.bpp, self.user_bits());
        if count < DIBSECTION_BYTES { query.count = BITMAP_BYTES; return query; }
        let bytes = &mut query.bytes;
        put32(bytes, DS_BMIH, INFO_HEADER_BYTES);
        put32(bytes, DS_BMIH + 4, header.width as u32);
        put32(bytes, DS_BMIH + 8, header.height.unsigned_abs());
        put16(bytes, DS_BMIH + 12, header.planes);
        put16(bytes, DS_BMIH + 14, header.bit_count);
        put32(bytes, DS_BMIH + 16, header.compression);
        put32(bytes, DS_BMIH + 20, header.size_image);
        put32(bytes, DS_BMIH + 24, header.x_ppm as u32);
        put32(bytes, DS_BMIH + 28, header.y_ppm as u32);
        put32(bytes, DS_BMIH + 32, header.clr_used);
        put32(bytes, DS_BMIH + 36, header.clr_important);
        // Only a bitfield section reports masks. The section handle and offset
        // are the caller's own, and zero for owner-allocated bits.
        if header.compression == BI_BITFIELDS {
            for (index, mask) in header.masks.iter().enumerate() { put32(bytes, DS_BITFIELDS + index * 4, *mask); }
        }
        let (section, offset) = self.section().map_or((0, 0), super::SectionBits::origin);
        bytes[DS_SECTION..DS_SECTION + 8].copy_from_slice(&section.to_le_bytes());
        put32(bytes, DS_OFFSET, offset);
        query.count = DIBSECTION_BYTES;
        query
    }
}

impl GdiManager {
    /// Object record of one bitmap handle, the stock bitmap included. # C: O(bitmaps)
    pub fn query_bitmap(&self, handle: u32, count: i32, has_buffer: bool) -> Result<ObjectQuery, GdiError> {
        if handle == DEFAULT_BITMAP_HANDLE {
            let mut query = ObjectQuery::empty();
            if !has_buffer { query.count = BITMAP_BYTES; return Ok(query); }
            if usize::try_from(count).unwrap_or(0) < BITMAP_BYTES { return Ok(query); }
            bitmap_record(&mut query.bytes, STOCK_EXTENT, STOCK_EXTENT, STOCK_WIDTH_BYTES, 1, 1, 0);
            query.count = BITMAP_BYTES;
            return Ok(query);
        }
        Ok(self.bitmap(handle)?.object_record(count, has_buffer))
    }
}

#[cfg(test)]
#[path = "../tests/bitmap_query.rs"]
mod tests;
