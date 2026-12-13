//! Device-independent image transfers: rows in, rows out, and rows drawn
//! straight onto a device context; 31fk§4.
use alloc::vec::Vec;
use super::{DibHeader, GdiError, GdiManager, Rgb, BI_BITFIELDS, BI_RLE4, BI_RLE8, default_masks, dib_stride, pixels, resolve, encode};
use super::super::{BltCoords, SharedDcColors, StretchMode};

/// One caller image: a header, its colour resolution and its stored bits.
pub struct DibImage<'a> { pub header: &'a DibHeader, pub table: &'a [Rgb], pub masks: [u32; 3], pub bits: &'a [u8] }

impl<'a> DibImage<'a> {
    /// Only a bitfield header carries its own channel masks; every other
    /// direct-colour image decodes through its depth's fixed layout, 8-8-8 for
    /// 24 and 32 bits and 5-5-5 for 16. # C: O(1)
    pub fn new(header: &'a DibHeader, table: &'a [Rgb], masks: [u32; 3], bits: &'a [u8]) -> Self {
        let masks = if header.compression == BI_BITFIELDS { masks } else { default_masks(u32::from(header.bit_count)) };
        Self { header, table, masks, bits }
    }

    /// Identical indexed formats transfer the index itself. Resolving through
    /// RGB loses information whenever two palette entries have the same color.
    /// # C: O(table)
    fn shares_indices(&self, bitmap: &super::Bitmap) -> bool {
        pixels::is_indexed(bitmap.bpp) && bitmap.bpp == u32::from(self.header.bit_count)
            && bitmap.color_table() == self.table
    }

    /// XRGB colour at one display position, where row zero is the top row
    /// whichever way the image stores its rows. # C: O(1)
    pub fn pixel(&self, x: i32, y: i32) -> Option<u32> {
        if x >= self.header.width { return None; }
        let raw = pixels::raw_pixel(self.bits, self.header.rows()?, u32::from(self.header.bit_count), x, y)?;
        Some(resolve(u32::from(self.header.bit_count), raw, self.table, self.masks))
    }

    /// Store one XRGB colour at a display position. # C: O(colour table)
    fn put_pixel(&self, bits: &mut [u8], x: i32, y: i32, color: u32) -> Option<()> {
        if x >= self.header.width { return None; }
        let depth = u32::from(self.header.bit_count);
        pixels::put_raw_pixel(bits, self.header.rows()?, depth, x, y, encode(depth, color, self.table, self.masks))
    }
}

/// Rows one transfer covers and the shift between image and object rows. The
/// caller's first scan line and row count select a band of the image; a
/// bottom-up image counts that band from its last row. # C: O(1)
pub fn transfer_band(top_down: bool, height: i32, start: u32, lines: u32) -> (i32, i32, i32, u32) {
    let start = start.min(i32::MAX as u32) as i32;
    if !top_down {
        let lines = (lines as i64).min(i64::from(height - start).max(0)) as i32;
        let top = if lines < height { height - lines } else { 0 };
        (-start, top, height, lines.max(0) as u32)
    } else {
        let taken = (lines as i64).min(i64::from(height)) as i32;
        ((height - lines.min(i32::MAX as u32) as i32).saturating_sub(start), 0, taken, lines)
    }
}

/// How one bitmap read-back request is answered. The caller's buffer holds
/// only the band it named, so the bytes handed back never exceed that band;
/// every admitted request with a depth also has its header's image size and
/// colour count rewritten, which is how a caller learns what to allocate.
/// | destination | depth | answer |
/// |---|---|---|
/// | none, or no rows, or first row past the image | 0 | `Shape`: the bitmap's own header |
/// | same | nonzero, admitted | `Size`: image size written back, result 1 |
/// | present with rows | admitted | `Rows`: at most `rows` rows copied, then image size |
/// | any | not admitted | `None`: result 0, nothing written |
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DibReadback { Shape, Size { size_image: u32 }, Rows { size_image: u32 } }

const BI_JPEG: u32 = 4;
const BI_PNG: u32 = 5;

impl DibHeader {
    /// Serialize a shape query in the caller's layout. Extended headers keep
    /// their original size tag and bytes beyond the base fields. # C: O(1)
    pub fn write_query(&self, size: u32, out: &mut [u8]) -> Option<usize> {
        let core = size == super::CORE_HEADER_BYTES;
        if !core && size < super::INFO_HEADER_BYTES { return None; }
        let len = if core { super::CORE_HEADER_BYTES } else { super::INFO_HEADER_BYTES } as usize;
        let bytes = out.get_mut(..len)?;
        bytes.fill(0);
        bytes[..4].copy_from_slice(&size.to_le_bytes());
        if core {
            bytes[4..6].copy_from_slice(&(self.width as u16).to_le_bytes());
            bytes[6..8].copy_from_slice(&(self.height as u16).to_le_bytes());
            bytes[8..10].copy_from_slice(&self.planes.to_le_bytes());
            bytes[10..12].copy_from_slice(&self.bit_count.to_le_bytes());
        } else {
            bytes[4..8].copy_from_slice(&self.width.to_le_bytes());
            bytes[8..12].copy_from_slice(&self.height.to_le_bytes());
            bytes[12..14].copy_from_slice(&self.planes.to_le_bytes());
            bytes[14..16].copy_from_slice(&self.bit_count.to_le_bytes());
            bytes[16..20].copy_from_slice(&self.compression.to_le_bytes());
            bytes[20..24].copy_from_slice(&self.size_image.to_le_bytes());
        }
        Some(len)
    }
}

impl DibHeader {
    /// Reject encoded destinations before looking up the DC, even for a
    /// zero-row call. A null buffer can still query the shape. # C: O(1)
    pub fn accepts_readback_buffer(&self, has_bits: bool) -> bool {
        !has_bits || !matches!(self.compression, BI_JPEG | BI_PNG)
    }
}

/// Classify one read-back request by the caller's header, first scan line, row
/// count and whether it passed a destination. # C: O(1)
pub fn dib_readback(header: &DibHeader, start: u32, lines: u32, has_bits: bool) -> Option<DibReadback> {
    // This check precedes the zero-line conversion to a shape query.
    if !header.accepts_readback_buffer(has_bits) { return None; }
    let rows_wanted = has_bits && lines != 0 && i64::from(start) < i64::from(header.height).abs();
    if !rows_wanted && header.bit_count == 0 { return Some(DibReadback::Shape); }
    if header.width <= 0 || header.height == 0 { return None; }
    let depth = u32::from(header.bit_count);
    let admitted = match header.compression {
        // Compressed rows can be sized but never retrieved.
        BI_RLE4 => depth == 4 && header.height > 0 && !rows_wanted,
        BI_RLE8 => depth == 8 && header.height > 0 && !rows_wanted,
        BI_BITFIELDS => (depth == 16 || depth == 32) && (lines == 0 || header.planes != 0),
        super::BI_RGB => matches!(depth, 1 | 4 | 8 | 16 | 24 | 32) && (lines == 0 || header.planes != 0),
        _ => false,
    };
    if !admitted { return None; }
    let size_image = header.image_size()?;
    Some(if rows_wanted { DibReadback::Rows { size_image } } else { DibReadback::Size { size_image } })
}

/// Bytes a band of `rows` rows occupies at the header's stride: the most a
/// read-back may write into the caller's destination. # C: O(1)
pub fn dib_band_bytes(header: &DibHeader, rows: u32) -> Option<usize> {
    let stride = dib_stride(header.width, u32::from(header.bit_count))?;
    let rows = i64::from(rows).min(i64::from(header.height).abs());
    usize::try_from(i64::from(stride).checked_mul(rows)?).ok()
}

impl GdiManager {
    /// Store caller image rows into a bitmap object, answering the row count
    /// the request named. # C: O(rows*width)
    pub fn put_dib_rows(&mut self, handle: u32, header: &DibHeader, table: &[Rgb], masks: [u32; 3],
        bits: &[u8], start: u32, lines: u32) -> Result<u32, GdiError> {
        self.put_image_rows(handle, DibImage::new(header, table, masks, bits), start, lines, None)
    }

    /// A nonempty SetDIBits request consumes the entire RLE stream. Its
    /// missing runs leave destination pixels intact. # C: O(width × height)
    pub fn put_rle_rows(&mut self, handle: u32, image: &super::RleImage, table: &[Rgb]) -> Result<u32, GdiError> {
        let decoded = DibImage::new(&image.header, table, [0; 3], &image.bits);
        self.put_image_rows(handle, decoded, 0, image.header.height.unsigned_abs(), Some(&image.written))
    }

    fn put_image_rows(&mut self, handle: u32, image: DibImage<'_>, start: u32, lines: u32,
        written: Option<&[bool]>) -> Result<u32, GdiError> {
        let (header, bits) = (image.header, image.bits);
        let height = header.height.checked_abs().ok_or(GdiError::InvalidDimensions)?;
        let (offset, top, bottom, result) = transfer_band(header.top_down(), height, start, lines);
        let bitmap = self.bitmap_mut(handle)?;
        let (width, object_height) = (bitmap.width.min(header.width), bitmap.height);
        let index_rows = if image.shares_indices(bitmap) { header.rows() } else { None };
        for row in top..bottom {
            let Some(target) = row.checked_add(offset) else { continue; };
            if target < 0 || target >= object_height { continue; }
            for column in 0..width {
                if let Some(mask) = written {
                    let index = row as usize * header.width as usize + column as usize;
                    if !mask.get(index).copied().unwrap_or(false) { continue; }
                }
                if let Some(rows) = index_rows {
                    if let Some(index) = pixels::raw_pixel(bits, rows, bitmap.bpp, column, row) {
                        pixels::put_raw_pixel(&mut bitmap.bits, bitmap.rows, bitmap.bpp, column, target, index);
                    }
                    continue;
                }
                let Some(color) = image.pixel(column, row) else { continue; };
                bitmap.put_pixel(column, target, color);
            }
        }
        Ok(result)
    }

    /// Read into the caller's band. Zero-pad rows outside the bitmap but
    /// report only rows supplied by it. # C: O(rows*width)
    pub fn take_dib_rows(&self, handle: u32, header: &DibHeader, table: &[Rgb], masks: [u32; 3],
        out: &mut [u8], start: u32, lines: u32) -> Result<u32, GdiError> {
        let image = DibImage::new(header, table, masks, &[]);
        let height = header.height.checked_abs().ok_or(GdiError::InvalidDimensions)?;
        let lines = header.readback_lines(start, lines);
        let (offset, top, bottom, _) = transfer_band(header.top_down(), height, start, lines);
        let bitmap = self.bitmap(handle)?;
        let width = bitmap.width.min(header.width);
        let mut result = 0;
        let len = dib_band_bytes(header, lines).ok_or(GdiError::InvalidDimensions)?;
        out.get_mut(..len).ok_or(GdiError::InvalidDimensions)?.fill(0);
        let index_rows = if image.shares_indices(bitmap) { header.rows() } else { None };
        for row in top..bottom {
            let Some(source) = row.checked_add(offset) else { continue; };
            if source < 0 || source >= bitmap.height { continue; }
            result += 1;
            for column in 0..width {
                if let Some(rows) = index_rows {
                    if let Some(index) = pixels::raw_pixel(bitmap.bits(), bitmap.rows, bitmap.bpp, column, source) {
                        pixels::put_raw_pixel(out, rows, bitmap.bpp, column, row, index);
                    }
                    continue;
                }
                let Some(color) = bitmap.pixel(column, source) else { continue; };
                image.put_pixel(out, column, row, color);
            }
        }
        Ok(result)
    }

    /// The header a shape query answers for one bitmap: its own extents, its
    /// depth, and the compression that depth reports. # C: O(bitmaps)
    pub fn dib_query_header(&self, handle: u32) -> Result<DibHeader, GdiError> {
        let bitmap = self.bitmap(handle)?;
        let bit_count = u16::try_from(bitmap.bpp).map_err(|_| GdiError::InvalidDimensions)?;
        let compression = if bit_count == 16 || bit_count == 32 { super::BI_BITFIELDS } else { super::BI_RGB };
        let mut header = DibHeader { width: bitmap.width, height: bitmap.height, planes: 1, bit_count,
            compression, size_image: 0, x_ppm: 0, y_ppm: 0,
            clr_used: if pixels::is_indexed(bitmap.bpp) { bitmap.color_table().len() as u32 } else { 0 },
            clr_important: 0, masks: bitmap.masks() };
        header.size_image = header.image_size().ok_or(GdiError::InvalidDimensions)?;
        Ok(header)
    }

    /// StretchDIBits has no source DC. A table-less monochrome destination
    /// therefore keys on default white in the source format. SetDIBitsToDevice
    /// uses the ordinary color conversion in draw_dib.
    /// # C: O(source pixels + clipped destination pixels + palette)
    pub fn stretch_dib_image(&mut self, dc: u32, dst: BltCoords, src: BltCoords, image: DibImage<'_>,
        code: u32, colors: SharedDcColors, mode: StretchMode, written: Option<&[bool]>) -> Result<(), GdiError> {
        use super::super::blt::{CopyWindow, SourcePixels};
        let header = image.header;
        if !self.dc_is_table_less_mono(dc) {
            return self.draw_dib(dc, dst, src, header, image.table, image.masks, image.bits, 0,
                header.height.unsigned_abs(), code, colors, mode, written).map(|_| ());
        }
        let depth = u32::from(header.bit_count);
        let rows = header.rows().ok_or(GdiError::InvalidDimensions)?;
        let key = encode(depth, 0x00ff_ffff, image.table, image.masks);
        // A sparse RLE coverage map uses full-image coordinates.
        let area = if written.is_some() { BltCoords { x: 0, y: 0, width: header.width, height: rows.height } } else { src };
        // Halftone reduction averages channels. Other modes combine the
        // destination bits directly, without a second palette lookup.
        let average = mode == super::super::HALFTONE && (dst.width != src.width || dst.height != src.height);
        let (set, format) = if average { (0x00ff_ffff, SourcePixels::Palette) } else { (1, SourcePixels::Stored) };
        let copy = CopyWindow::capture(area, header.width, rows.height, |x,y| {
            let raw = pixels::raw_pixel(image.bits, rows, depth, x, y);
            if raw == Some(key) { set } else { 0 }
        })?;
        let source = if written.is_some() { src } else { copy.rect };
        self.blt_values(dc, dst, source, &copy.words, copy.width, copy.height, code, colors, mode,
            format, written)
    }

    /// Draw caller image rows straight onto a device context, through the same
    /// raster operation and stretch sampling a context-to-context copy uses.
    /// `written`, for an expanded run-length image, clips the copy to the
    /// pixels its stream supplied. # C: O(destination pixels)
    pub fn draw_dib(&mut self, dc: u32, dst: BltCoords, src: BltCoords, header: &DibHeader, table: &[Rgb],
        masks: [u32; 3], bits: &[u8], start: u32, lines: u32, code: u32, colors: SharedDcColors,
        mode: StretchMode, written: Option<&[bool]>) -> Result<u32, GdiError> {
        let image = DibImage::new(header, table, masks, bits);
        let height = header.height.checked_abs().ok_or(GdiError::InvalidDimensions)?;
        let (_, top, bottom, result) = transfer_band(header.top_down(), height, start, lines);
        let count = (header.width as usize).checked_mul(height as usize).ok_or(GdiError::InvalidDimensions)?;
        let mut raster = Vec::new();
        raster.try_reserve_exact(count).map_err(|_| GdiError::HandleLimit)?;
        for row in 0..height { for column in 0..header.width {
            let inside = row >= top && row < bottom;
            raster.push(if inside { image.pixel(column, row).unwrap_or(0) } else { 0 });
        } }
        if dst.width == 0 || dst.height == 0 || src.width == 0 || src.height == 0 { return Err(GdiError::InvalidDimensions); }
        self.blt_values(dc, dst, src, &raster, header.width, height, code, colors, mode,
            super::super::blt::SourcePixels::from_depth(u32::from(header.bit_count)), written)?;
        Ok(result)
    }
}

#[cfg(test)]
#[path = "../tests/bitmap_transfer.rs"]
mod tests;
