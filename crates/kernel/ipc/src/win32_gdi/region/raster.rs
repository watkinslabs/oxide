//! Region drawing into a device context: fill, frame and invert; 31fk§6.
//! Each operation paints the region's rectangles through the same clipped raster
//! path a rectangle blit uses, so device clipping applies identically.
use super::{GdiError, GdiManager, query};
use crate::win32_window::PaintRegion;

/// Pattern copy: every destination pixel becomes the brush pattern.
const PATCOPY: u32 = 0x00F0_0021;
/// Destination inversion: the fill this leaves is the bitwise complement of the surface.
const DSTINVERT: u32 = 0x0055_0009;

impl GdiManager {
    /// Paint exact region coverage with the currently selected brush. # C: O(region rectangles + pixels)
    pub fn fill_region_coverage(&mut self, dc: u32, region: &PaintRegion) -> Result<(), GdiError> {
        self.paint_region(dc, region, PATCOPY, None)
    }

    fn paint_region(&mut self, dc: u32, region: &PaintRegion, rop: u32, map: Option<crate::win32_gdi::RasterMap>) -> Result<(), GdiError> {
        for rect in region.rects() {
            // Region edges have no pen border adjustment. Path coverage is
            // already in device coordinates and must pass through unchanged.
            let point = |x, y| match map {
                Some(map) => map.point(x, y).ok_or(GdiError::InvalidDimensions),
                None => Ok((x, y)),
            };
            let (x, y) = point(rect.left, rect.top)?;
            let (x2, y2) = point(rect.right, rect.bottom)?;
            if x == x2 || y == y2 { continue; }
            let width = i32::try_from(x.abs_diff(x2)).map_err(|_| GdiError::InvalidDimensions)?;
            let height = i32::try_from(y.abs_diff(y2)).map_err(|_| GdiError::InvalidDimensions)?;
            self.pat_blt(dc, x.min(x2), y.min(y2), width, height, rop)?;
        }
        Ok(())
    }

    fn paint_logical_region(&mut self, dc: u32, region: &PaintRegion, rop: u32) -> Result<(), GdiError> {
        let map = crate::win32_gdi::RasterMap::new(self.dc_attr(dc)?, None).ok_or(GdiError::InvalidDimensions)?;
        self.paint_region(dc, region, rop, Some(map))
    }

    /// Paint region coverage with one brush, restoring the previously selected brush. # C: O(region rectangles + pixels)
    pub fn fill_region(&mut self, dc: u32, region: u32, brush: u32) -> Result<(), GdiError> {
        let region = self.region_snapshot(region)?;
        let previous = self.select_brush(dc, brush)?;
        let result = self.paint_logical_region(dc, &region, PATCOPY);
        self.select_brush(dc, previous)?;
        result
    }

    /// The frame is the region minus its inward four-way intersection. # C: O(region operations + pixels)
    pub fn frame_region(&mut self, dc: u32, region: u32, brush: u32, width: i32, height: i32) -> Result<(), GdiError> {
        let region = self.region_snapshot(region)?;
        let frame = query::frame_region(&region, width, height)?;
        let previous = self.select_brush(dc, brush)?;
        let result = self.paint_logical_region(dc, &frame, PATCOPY);
        self.select_brush(dc, previous)?;
        result
    }

    /// Inversion complements the covered pixels and selects no brush. # C: O(region rectangles + pixels)
    pub fn invert_region(&mut self, dc: u32, region: u32) -> Result<(), GdiError> {
        let region = self.region_snapshot(region)?;
        self.paint_logical_region(dc, &region, DSTINVERT)
    }
}

#[cfg(test)]
#[path = "../tests/region_raster.rs"]
mod tests;
