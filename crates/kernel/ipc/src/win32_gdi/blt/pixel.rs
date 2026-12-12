//! Single-pixel access and flood fill; 31fk§4.
use alloc::vec::Vec;
use super::super::{DcColor, GdiError, GdiManager, Rect, CLR_INVALID};

/// Flood fill stops at a border colour, or spreads across one surface colour.
pub const FLOODFILLBORDER: u32 = 0;
pub const FLOODFILLSURFACE: u32 = 1;
const RGB_MASK: u32 = 0x00ff_ffff;

impl GdiManager {
    /// Colour of one clipped device pixel; a position the clip excludes has
    /// no colour to report. # C: O(DCs + region rectangles)
    pub fn get_pixel(&mut self, dc: u32, x: i32, y: i32) -> Result<u32, GdiError> {
        let target = self.raster_dc(dc)?;
        if !target.covers(x, y) { return Ok(CLR_INVALID); }
        Ok(target.read(x, y).map_or(CLR_INVALID, |color| color & RGB_MASK))
    }

    /// Combine one clipped device pixel with a COLORREF resolved for this
    /// destination (`bitmap/pixel_color.rs`; no monochrome foreground rule)
    /// through the context's binary raster mode, answering the XRGB colour of
    /// the value combined, as the reference does whether or not the clip
    /// admits the position. # C: O(DCs + region rectangles + palette)
    pub fn set_pixel(&mut self, dc: u32, x: i32, y: i32, colorref: u32) -> Result<u32, GdiError> {
        let rop = self.dc_attr(dc)?.page.rop_mode as u16;
        self.set_pixel_rop(dc, x, y, colorref, rop)
    }

    /// A bound client sets ROP2 in the same page as the drawing coordinates.
    /// # C: O(DCs + region rectangles + palette)
    pub fn set_pixel_rop(&mut self, dc: u32, x: i32, y: i32, colorref: u32, rop: u16) -> Result<u32, GdiError> {
        if !(1..=16).contains(&rop) { return Err(GdiError::InvalidDimensions); }
        // A raw value lands unconverted only in a bitmap's own storage.
        let resolved = self.dc_colorref(dc, colorref);
        let raw = match resolved { DcColor::Pixel(raw) if self.dc_bitmap(dc).is_some() => Some(raw), _ => None };
        let color = match resolved { DcColor::Rgb(color) => color, pixel => self.dc_resolved_xrgb(dc, pixel) };
        if let (Some(right), Some(bottom)) = (x.checked_add(1), y.checked_add(1)) {
            self.add_clipped_bounds(dc, Rect { left: x, top: y, right, bottom })?;
        }
        let mut target = self.raster_dc(dc)?;
        let value = raw.unwrap_or_else(|| target.pixel_value(color));
        target.update_stored(x, y, |old| super::rop2(rop, value, old));
        Ok(target.value_color(value) & RGB_MASK)
    }

    /// Spread the selected brush colour from one seed. A border fill stops at
    /// the named colour; a surface fill covers exactly the connected run of it.
    /// A seed outside the clip fills nothing. # C: O(clipped pixels)
    pub fn ext_flood_fill(&mut self, dc: u32, x: i32, y: i32, color: u32, fill_type: u32,
        colors: super::super::SharedDcColors) -> Result<(), GdiError> {
        if fill_type != FLOODFILLBORDER && fill_type != FLOODFILLSURFACE { return Err(GdiError::InvalidDimensions); }
        let color = self.dc_colorref(dc, color);
        let fill = self.realized_brush_fill(dc, colors)?;
        let mut target = self.raster_dc(dc)?;
        let clip = target.bounds();
        let color = match color { DcColor::Rgb(rgb) => target.pixel_value(rgb), DcColor::Pixel(raw) => raw };
        let Some(seed) = target.read_stored(x, y) else { return Err(GdiError::InvalidDimensions); };
        let admits = |candidate: u32| if fill_type == FLOODFILLBORDER { candidate != color } else { candidate == color };
        if !admits(seed) { return Err(GdiError::InvalidDimensions); }
        let (span, rows) = ((clip.right - clip.left).max(0) as usize, (clip.bottom - clip.top).max(0) as usize);
        let cells = span.checked_mul(rows).ok_or(GdiError::InvalidDimensions)?;
        let mut visited = Vec::new();
        visited.try_reserve_exact(cells).map_err(|_| GdiError::HandleLimit)?;
        visited.resize(cells, false);
        let mut pending = Vec::new();
        pending.try_reserve(1).map_err(|_| GdiError::HandleLimit)?;
        pending.push((x, y));
        let mut filled = super::super::empty_bounds();
        while let Some((x, y)) = pending.pop() {
            if x < clip.left || x >= clip.right || y < clip.top || y >= clip.bottom { continue; }
            let slot = (y - clip.top) as usize * span + (x - clip.left) as usize;
            if visited[slot] { continue; }
            visited[slot] = true;
            let Some(current) = target.read_stored(x, y) else { continue; };
            if !admits(current) { continue; }
            // The filled area counts toward the bounds whatever the brush paints there.
            super::super::add_bounds_rect(&mut filled, &Rect { left: x, top: y, right: x + 1, bottom: y + 1 });
            if let Some(paint) = fill.pixel(&target, x, y) {
                target.update_stored(x, y, |_| paint);
            }
            pending.try_reserve(4).map_err(|_| GdiError::HandleLimit)?;
            for step in [(1, 0), (-1, 0), (0, 1), (0, -1)] { pending.push((x + step.0, y + step.1)); }
        }
        drop(target);
        self.add_clipped_bounds(dc, filled)
    }
}

#[cfg(test)]
#[path = "../tests/blt_pixel.rs"]
mod tests;
