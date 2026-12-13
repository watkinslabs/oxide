//! Binding one bitmap to a memory device context; 31fk§4.
use super::{GdiError, GdiManager};
use super::super::DEFAULT_BITMAP_HANDLE;

/// Depth of the stock bitmap a memory context holds before any selection.
const STOCK_BITMAP_BPP: u32 = 1;
use alloc::vec::Vec;

/// Depth a device-dependent bitmap must match to be selectable, beyond
/// monochrome: the device's own depth. A display-compatible context also
/// accepts thirty-two bits because it emulates every other depth.
const DISPLAY_DEPTH: u32 = super::super::SURFACE_BITS_PER_PIXEL;
/// The stock bitmap is one pixel square.
const DEFAULT_BITMAP_EXTENT: i32 = 1;
const DEFAULT_BITMAP_PIXELS: usize = 1;

impl GdiManager {
    /// The bitmap one device context renders into, if it selected one. # C: O(DCs)
    pub fn dc_bitmap(&self, dc: u32) -> Option<u32> {
        self.dcs.iter().find(|(id, _)| *id == dc).and_then(|(_, state)| state.bitmap)
    }

    /// Depth of the surface a memory device context renders into: its selected
    /// bitmap's, or the stock 1x1 monochrome bitmap's when it selected none.
    /// Any other kind of context has no selected surface. # C: O(DCs + bitmaps)
    pub fn memory_dc_surface_bpp(&self, dc: u32) -> Result<Option<u32>, GdiError> {
        let state = &self.dcs.iter().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1;
        if crate::win32_gdi::DcKind::of_handle(dc) != Some(crate::win32_gdi::DcKind::Memory) { return Ok(None); }
        match state.bitmap { Some(bitmap) => Ok(Some(self.bitmap(bitmap)?.bpp)), None => Ok(Some(STOCK_BITMAP_BPP)) }
    }

    /// Only a memory device context selects a bitmap; every other context
    /// answers nothing. A memory context with no bitmap of its own holds the
    /// stock 1x1 monochrome bitmap, so the first selection reports that stock
    /// handle as the previous object, and selecting the stock handle releases
    /// the caller's bitmap and returns the context to 1x1. Selecting the bitmap
    /// a context already holds changes nothing and reports it. A bitmap already
    /// selected in another context is refused, as is a device-dependent bitmap
    /// whose depth the device neither matches nor emulates. Success resizes the
    /// context to the bitmap.
    /// # C: O(DCs + bitmaps)
    pub fn select_bitmap(&mut self, dc: u32, bitmap: u32) -> Result<u32, GdiError> {
        let state = &self.dcs.iter().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1;
        if crate::win32_gdi::DcKind::of_handle(dc) != Some(crate::win32_gdi::DcKind::Memory) { return Err(GdiError::NoSuchObject); }
        state.ensure_active()?;
        let previous = state.bitmap.unwrap_or(DEFAULT_BITMAP_HANDLE);
        if previous == bitmap { return Ok(bitmap); }
        // The DC returned by D3DKMT owns a fixed view of the supplied memory.
        if state.bitmap.is_some() && matches!(self.bitmap(previous)?.bits, super::Storage::Caller(_)) {
            return Err(GdiError::InvalidDimensions);
        }
        if bitmap == DEFAULT_BITMAP_HANDLE { return self.select_default_bitmap(dc, previous); }
        let selected = self.bitmap(bitmap)?;
        let (width, height, bpp, is_dib) = (selected.width, selected.height, selected.bpp, selected.dib.is_some());
        if self.dcs.iter().any(|(id, other)| *id != dc && other.bitmap == Some(bitmap)) { return Err(GdiError::NoSuchObject); }
        if !is_dib && bpp != 1 && bpp != DISPLAY_DEPTH { return Err(GdiError::InvalidDimensions); }
        let state = &mut self.dcs.iter_mut().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.bitmap = Some(bitmap);
        state.width = width;
        state.height = height;
        // The visible rectangle is the selected surface: accumulated bounds
        // are clipped to it.
        state.attr.set_vis_rect(width, height);
        state.clip = None;
        state.paint_clip = None;
        self.collect_deleted_bitmaps();
        Ok(previous)
    }

    /// Put the stock bitmap back: the context owns a fresh 1x1 surface again
    /// and the bitmap it held becomes free to delete. Allocation precedes
    /// mutation. # C: O(DCs + bitmaps)
    fn select_default_bitmap(&mut self, dc: u32, previous: u32) -> Result<u32, GdiError> {
        let mut pixels = Vec::new();
        pixels.try_reserve_exact(DEFAULT_BITMAP_PIXELS).map_err(|_| GdiError::HandleLimit)?;
        pixels.resize(DEFAULT_BITMAP_PIXELS, 0);
        let state = &mut self.dcs.iter_mut().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.bitmap = None;
        state.width = DEFAULT_BITMAP_EXTENT;
        state.height = DEFAULT_BITMAP_EXTENT;
        state.pixels = pixels;
        state.attr.set_vis_rect(DEFAULT_BITMAP_EXTENT, DEFAULT_BITMAP_EXTENT);
        state.pending_output.resized(DEFAULT_BITMAP_EXTENT, DEFAULT_BITMAP_EXTENT);
        state.clip = None;
        state.paint_clip = None;
        self.collect_deleted_bitmaps();
        Ok(previous)
    }
}

#[cfg(test)]
#[path = "../tests/bitmap_select.rs"]
mod tests;
