//! Read-only canonical identity snapshots for client ABI publication.
use super::*;

/// Selected-object query kind naming the bitmap surface.
const TYPE_SURFACE: u32 = 0x05_0000;
const TYPE_PALETTE: u32 = 0x08_0000;

/// Widest record an object query answers: a DIBSECTION.
pub const OBJECT_QUERY_BYTES: usize = bitmap::DIBSECTION_BYTES;

/// Record bytes an object query produced and how many of them the caller gets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectQuery { pub bytes: [u8; OBJECT_QUERY_BYTES], pub count: usize }

impl ObjectQuery {
    /// # C: O(1)
    pub fn empty() -> Self { Self { bytes: [0; OBJECT_QUERY_BYTES], count: 0 } }
    /// The prefix the caller receives. # C: O(1)
    pub fn record(&self) -> &[u8] { &self.bytes[..self.count.min(OBJECT_QUERY_BYTES)] }
}

impl GdiManager {
    /// Object query dispatched by the handle's kind: a bitmap answers its
    /// BITMAP or DIBSECTION record, a brush its LOGBRUSH, a pen its LOGPEN or
    /// EXTLOGPEN, a palette its entry count, a font its LOGFONTW. Kinds with
    /// no record (DCs, regions) answer nothing.
    /// # C: O(objects)
    pub fn query_object(&self, handle: u32, count: i32, has_buffer: bool) -> Result<ObjectQuery, GdiError> {
        if handle == DEFAULT_BITMAP_HANDLE || self.bitmaps.iter().any(|(id, _)| *id == handle) {
            return self.query_bitmap(handle, count, has_buffer);
        }
        if self.is_brush(handle) { return self.query_brush(handle, count, has_buffer); }
        if self.is_pen(handle) { return self.query_pen(handle, count, has_buffer); }
        if self.palette_count(handle).is_some() { return self.query_palette(handle, count, has_buffer); }
        self.query_font(handle, count, has_buffer)
    }

    /// A palette's record is its 16-bit entry count. # C: O(palettes)
    pub fn query_palette(&self, handle: u32, count: i32, has_buffer: bool) -> Result<ObjectQuery, GdiError> {
        const WORD_BYTES: usize = 2;
        let entries = self.palette_count(handle).ok_or(GdiError::NoSuchObject)?;
        let mut query = ObjectQuery::empty();
        query.bytes[..WORD_BYTES].copy_from_slice(&(entries as u16).to_le_bytes());
        query.count = if !has_buffer || count < 0 { WORD_BYTES } else { (count as usize).min(WORD_BYTES) };
        Ok(query)
    }

    /// Read selected identity using internal GDI type bits, never public OBJ indices.
    /// # C: O(DCs)
    pub fn selected_object(&self, dc: u32, kind: u32) -> Option<u32> {
        let state = &self.dcs.iter().find(|(id, _)| *id == dc)?.1;
        state.ensure_active().ok()?;
        match kind {
            TYPE_FONT => Some(state.font.unwrap_or(DEFAULT_DC_FONT_HANDLE)),
            TYPE_BRUSH => state.brush.or_else(|| self.stock_object(0).map(|stock| stock.handle)),
            TYPE_PEN | TYPE_EXTPEN => Some(state.pen),
            TYPE_PALETTE => Some(state.palette.unwrap_or(DEFAULT_PALETTE_HANDLE)),
            // The surface type names the selected bitmap; a memory DC starts
            // with the stock one-pixel bitmap.
            TYPE_SURFACE => state.bitmap.or((DcKind::of_handle(dc) == Some(DcKind::Memory)).then_some(DEFAULT_BITMAP_HANDLE)),
            _ => None,
        }
    }
    /// Existing window DC lookup never allocates or resizes. # C: O(windows)
    pub fn window_dc(&self, hwnd: u32) -> Option<u32> {
        self.window_dcs.iter().find(|(window, _)| *window == hwnd).map(|(_, dc)| *dc)
    }

    /// Presentation identity comes from the same live DC backing association. # C: O(DCs + windows)
    pub fn dc_presentation_owner(&self,dc:u32)->Option<(u32,u32)>{
        let state=&self.dcs.iter().find(|(id,_)|*id==dc)?.1;
        state.ensure_active().ok()?;if state.bitmap.is_some(){return None;}
        let backing=state.lease.as_ref().map_or(dc,|lease|lease.backing);
        self.window_dcs.iter().find(|(_,id)|*id==backing).copied()
    }

    /// Only full identities are authoritative, including retained selections.
    /// The owner releases the slot only when it drops the underlying object.
    /// # C: O(1)
    pub fn contains_object(&self, handle: u32) -> bool {
        self.resolve_gdi_handle(handle) == Some(handle)
    }

    /// Filter the prior snapshot in place, including any dependent objects
    /// collected when their last selection disappeared. # C: O(objects)
    pub fn retired_handles(&self, mut before: Vec<u32>) -> Vec<u32> {
        before.retain(|handle| !self.contains_object(*handle));
        before
    }

    /// Owned identity snapshot; no borrowed object escapes publication setup. # C: O(objects)
    pub fn live_handles(&self) -> Vec<u32> {
        (0..=super::DEFAULT_BITMAP).filter_map(|index| self.stock_object(index).map(|object| object.handle))
            .chain(self.dcs.iter().map(|(id, _)| *id)).chain(self.fonts.iter().map(|(id, _)| *id))
            .chain(self.brushes.iter().map(|(id, _)| *id)).chain(self.regions.iter().map(|(id, _)| *id))
            .chain(self.pens.iter().map(|(id, _)| *id)).chain(self.bitmaps.iter().map(|(id, _)| *id))
            .chain(self.palettes.iter().map(|(id, _)| *id)).chain(self.client_objs.iter().copied()).collect()
    }
}

#[cfg(test)]
#[path = "tests/projection.rs"]
mod tests;
