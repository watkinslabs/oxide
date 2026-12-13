//! NtGdiIcmBrushInfo reads a brush's private DIB, independent of selection.
//! Keep the format metadata that pixel decoding alone cannot reconstruct.
use super::{BitmapPattern, DibHeader, GdiError, Vec, BI_BITFIELDS, DIB_PAL_COLORS,
    DIB_RGB_COLORS, INFO_HEADER_BYTES, pixels};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct PatternFormat {
    pub(super) usage: u32,
    compression: u32,
    x_ppm: i32,
    y_ppm: i32,
    important: u32,
}

impl PatternFormat {
    pub(super) fn dib(header: &DibHeader, usage: u32) -> Self {
        Self { usage, compression: header.compression, x_ppm: header.x_ppm,
            y_ppm: header.y_ppm, important: header.clr_important }
    }

    pub(super) fn bitmap(header: Option<&DibHeader>) -> Self {
        header.map(|h| Self::dib(h, DIB_RGB_COLORS)).unwrap_or_default()
    }
}

/// Only requested buffers are allocated. Size and usage queries are O(1).
pub struct BrushInfo {
    pub info: Vec<u8>,
    pub bits: Vec<u8>,
    pub size: u32,
    pub usage: u32,
}

impl BitmapPattern {
    pub(in crate::win32_gdi) fn brush_info(&self, want_info: bool, want_bits: bool) -> Result<BrushInfo, GdiError> {
        let size = u32::try_from(self.bits.len()).map_err(|_| GdiError::InvalidDimensions)?;
        let mut info = Vec::new();
        let mut bits = Vec::new();
        if want_info { self.write_info(&mut info, size)?; }
        if want_bits {
            bits.try_reserve_exact(self.bits.len()).map_err(|_| GdiError::HandleLimit)?;
            if self.rows.bottom_up { bits.extend_from_slice(&self.bits); }
            else {
                let stride = self.rows.stride as usize;
                if stride == 0 { return Err(GdiError::InvalidDimensions); }
                for row in self.bits.rchunks_exact(stride) { bits.extend_from_slice(row); }
            }
        }
        Ok(BrushInfo { info, bits, size, usage: self.format.usage })
    }

    fn write_info(&self, out: &mut Vec<u8>, size: u32) -> Result<(), GdiError> {
        let format = self.format;
        let header = DibHeader { width: self.width, height: self.height, planes: 1, bit_count: self.bpp as u16,
            compression: format.compression, size_image: size, x_ppm: format.x_ppm, y_ppm: format.y_ppm,
            clr_used: 0, clr_important: format.important, masks: self.masks };
        let count = if format.usage == DIB_PAL_COLORS { self.pal.len() } else { header.color_table_len() as usize };
        let extra = if header.compression == BI_BITFIELDS { 12 }
            else if format.usage == DIB_PAL_COLORS { count * 2 } else { count * 4 };
        out.try_reserve_exact(INFO_HEADER_BYTES as usize + extra).map_err(|_| GdiError::HandleLimit)?;
        out.resize(INFO_HEADER_BYTES as usize, 0);
        header.write_query(INFO_HEADER_BYTES, out).ok_or(GdiError::InvalidDimensions)?;
        out[24..28].copy_from_slice(&format.x_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&format.y_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&(count as u32).to_le_bytes());
        out[36..40].copy_from_slice(&format.important.to_le_bytes());
        if header.compression == BI_BITFIELDS {
            for mask in self.masks { out.extend_from_slice(&mask.to_le_bytes()); }
        } else if format.usage == DIB_PAL_COLORS {
            for index in &self.pal { out.extend_from_slice(&index.to_le_bytes()); }
        } else if count != 0 {
            let defaults;
            let colors = if self.table.is_empty() {
                defaults = pixels::default_table(self.bpp).ok_or(GdiError::HandleLimit)?;
                &defaults
            } else { &self.table };
            for color in colors.iter().take(count) { out.extend_from_slice(&color.xrgb().to_le_bytes()); }
            out.resize(INFO_HEADER_BYTES as usize + extra, 0);
        }
        Ok(())
    }
}
