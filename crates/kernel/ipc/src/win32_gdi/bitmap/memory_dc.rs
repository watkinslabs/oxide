//! A D3DKMT memory DC owns its bitmap and borrows the caller's storage.
//! Row addressing uses pitch. GetObject reports the packed DIB stride.
use super::{Bitmap, DibHeader, GdiError, GdiManager, Rgb, Rows, Storage, BI_BITFIELDS, BI_RGB, MAX_BITMAP_BYTES,
    default_masks, dib_stride, pixels};
use alloc::vec::Vec;
#[cfg(not(target_os = "oxide-kernel"))]
use core::ops::{Deref, DerefMut};

#[cfg(target_os = "oxide-kernel")]
#[path = "pinned_pixels.rs"]
mod pinned;
#[cfg(target_os = "oxide-kernel")]
pub use pinned::CallerPixels;

#[cfg(not(target_os = "oxide-kernel"))]
pub struct CallerPixels(Vec<u8>);
#[cfg(not(target_os = "oxide-kernel"))]
impl CallerPixels {
    pub fn address(&self) -> u64 { self.0.as_ptr() as u64 }
}
#[cfg(not(target_os = "oxide-kernel"))]
impl Deref for CallerPixels {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.0 }
}
#[cfg(not(target_os = "oxide-kernel"))]
impl DerefMut for CallerPixels {
    fn deref_mut(&mut self) -> &mut [u8] { &mut self.0 }
}

// D3DDDIFORMAT values from d3dukmdt.h.
const R8G8B8: u32 = 20;
const A8R8G8B8: u32 = 21;
const X8R8G8B8: u32 = 22;
const R5G6B5: u32 = 23;
const X1R5G5B5: u32 = 24;
const A1R5G5B5: u32 = 25;
const A4R4G4B4: u32 = 26;
const X4R4G4B4: u32 = 30;
const P8: u32 = 41;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryDcLayout {
    header: DibHeader,
    packed: i32,
    pitch: i32,
    len: usize,
}

impl MemoryDcLayout {
    /// Validate a top-down D3D surface before touching its pages. # C: O(1)
    pub fn new(format: u32, width: u32, height: u32, pitch: u32) -> Option<Self> {
        let (depth, masks) = match format {
            R8G8B8 => (24, default_masks(24)),
            A8R8G8B8 | X8R8G8B8 => (32, default_masks(32)),
            R5G6B5 => (16, [0xf800,0x07e0,0x001f]),
            X1R5G5B5 | A1R5G5B5 => (16, [0x7c00,0x03e0,0x001f]),
            A4R4G4B4 | X4R4G4B4 => (16, [0x0f00,0x00f0,0x000f]),
            P8 => (8, [0;3]),
            _ => return None,
        };
        let len = pitch.checked_mul(height)?;
        if width == 0 || len == 0 || i64::from(len) > MAX_BITMAP_BYTES { return None; }
        let width = i32::try_from(width).ok()?;
        let packed = dib_stride(width, depth)?;
        let pitch = i32::try_from(pitch).ok()?;
        if pitch < packed { return None; }
        let colors = if format == P8 { 256 } else { 0 };
        let header = DibHeader { width, height: -i32::try_from(height).ok()?, planes: 1, bit_count: depth as u16,
            compression: if depth == 16 { BI_BITFIELDS } else { BI_RGB }, size_image: 0, x_ppm: 0, y_ppm: 0,
            clr_used: colors, clr_important: colors, masks };
        Some(Self { header, packed, pitch, len: len as usize })
    }

    /// # C: O(1)
    pub fn byte_len(self) -> usize { self.len }
    /// # C: O(1)
    pub fn palette_entries(self) -> usize { self.header.clr_used as usize }
}

impl GdiManager {
    /// Register both objects together, leaving no handle on failure. No
    /// framebuffer allocation occurs here. # C: O(objects + palette entries)
    pub fn create_memory_dc(&mut self, device: u32, layout: MemoryDcLayout, bits: CallerPixels, mut table: Vec<Rgb>)
        -> Result<(u32,u32), GdiError> {
        self.dc_attr(device)?;
        if bits.len() != layout.len { return Err(GdiError::InvalidDimensions); }
        let header = layout.header;
        let bpp = u32::from(header.bit_count);
        if table.is_empty() && layout.palette_entries() != 0 {
            table = pixels::default_table(bpp).ok_or(GdiError::HandleLimit)?;
        }
        if table.len() != layout.palette_entries() { return Err(GdiError::InvalidDimensions); }
        let height = -header.height;
        let bitmap = self.push_bitmap(Bitmap { width: header.width, height, planes: 1, bpp,
            width_bytes: layout.packed, size: (0,0), dib: Some(header), rows: Rows::top_down(layout.pitch,height),
            bits: Storage::Caller(bits), table, deleted: false })?;
        let dc = match self.create_dc(1,1) {
            Ok(dc) => dc,
            Err(e) => { self.delete_bitmap(bitmap)?; return Err(e); }
        };
        if let Err(e) = self.select_bitmap(dc, bitmap) {
            self.delete_object(dc)?;
            self.delete_bitmap(bitmap)?;
            return Err(e);
        }
        Ok((dc, bitmap))
    }

    /// Only a matching pair may retire the caller's pin. # C: O(objects)
    pub fn destroy_memory_dc(&mut self, dc: u32, bitmap: u32) -> Result<(), GdiError> {
        if self.dc_bitmap(dc) != Some(bitmap) || !matches!(self.bitmap(bitmap)?.bits, Storage::Caller(_)) {
            return Err(GdiError::NoSuchObject);
        }
        self.delete_bitmap(bitmap)?;
        self.delete_object(dc)
    }
}

#[cfg(test)]
#[path = "../tests/memory_dc.rs"]
mod tests;
