//! An icon's colour bitmap and AND mask read back as ARGB words, the form a
//! display driver publishes a window icon in: the colour rows as 32-bit
//! top-down image rows, and, when no pixel carries alpha, opacity taken from
//! the mask, a clear mask bit being an opaque pixel.
use alloc::vec::Vec;
use super::{DibHeader, GdiError, GdiManager, Rgb, BI_RGB};

/// Alpha byte of one ARGB word.
const ALPHA: u32 = 0xff00_0000;
/// The monochrome table a mask is read through: index 1 is white, a set bit.
const MONO_TABLE: [Rgb; 2] = [Rgb { red: 0, green: 0, blue: 0 }, Rgb { red: 0xff, green: 0xff, blue: 0xff }];

/// A top-down image header of one depth. # C: O(1)
fn header(width: i32, height: i32, bit_count: u16) -> DibHeader {
    DibHeader { width, height: -height, planes: 1, bit_count, compression: BI_RGB, size_image: 0, x_ppm: 0, y_ppm: 0,
        clr_used: 0, clr_important: 0, masks: [0; 3] }
}

/// A zeroed byte buffer, or the allocation failure. # C: O(len)
fn zeroed(len: usize) -> Result<Vec<u8>, GdiError> {
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| GdiError::InvalidDimensions)?;
    out.resize(len, 0);
    Ok(out)
}

impl GdiManager {
    /// Width, height and ARGB rows of one icon image. # C: O(width*height)
    pub fn icon_argb(&self, color: u32, mask: u32) -> Result<(u32, u32, Vec<u32>), GdiError> {
        let (width, height) = { let bitmap = self.bitmap(color)?; (bitmap.width, bitmap.height) };
        let lines = u32::try_from(height).map_err(|_| GdiError::InvalidDimensions)?;
        let count = usize::try_from(width).ok().zip(usize::try_from(height).ok()).and_then(|(w, h)| w.checked_mul(h))
            .ok_or(GdiError::InvalidDimensions)?;
        let mut bytes = zeroed(count.checked_mul(4).ok_or(GdiError::InvalidDimensions)?)?;
        self.take_dib_rows(color, &header(width, height, 32), &[], [0; 3], &mut bytes, 0, lines)?;
        let mut argb: Vec<u32> = Vec::new();
        argb.try_reserve_exact(count).map_err(|_| GdiError::InvalidDimensions)?;
        argb.extend(bytes.chunks_exact(4).map(|p| u32::from_le_bytes([p[0], p[1], p[2], p[3]])));
        if !argb.iter().any(|pixel| pixel & ALPHA != 0) {
            let stride = (width as usize).div_ceil(32) * 4;
            let mut bits = zeroed(stride.checked_mul(height as usize).ok_or(GdiError::InvalidDimensions)?)?;
            self.take_dib_rows(mask, &header(width, height, 1), &MONO_TABLE, [0; 3], &mut bits, 0, lines)?;
            for (index, pixel) in argb.iter_mut().enumerate() {
                let (row, column) = (index / width as usize, index % width as usize);
                if (bits[row * stride + column / 8] << (column % 8)) & 0x80 == 0 { *pixel |= ALPHA; }
            }
        }
        Ok((width as u32, height as u32, argb))
    }
}

#[cfg(test)]
#[path = "../tests/bitmap_argb.rs"]
mod tests;
