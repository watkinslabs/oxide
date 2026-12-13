//! Attribute reads and writes the device-context state ordinals project.
use super::{DcAttr, GdiError, GdiManager};
use crate::win32_gdi::{DeviceGeometry, PageAttr, Rect, Xform, Point, Size, LAYOUT_RTL, MM_ANISOTROPIC, GM_ADVANCED};

/// A layout query that cannot resolve its device context reports this. It is
/// the same sentinel every GDI call uses for an unusable result.
pub const GDI_ERROR: u32 = 0xffff_ffff;

impl GdiManager {
    /// Snapshot one device context's attribute block. # C: O(DCs)
    pub fn dc_attr(&self, dc: u32) -> Result<DcAttr, GdiError> {
        let state = &self.dcs.iter().find(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.ensure_active()?;
        Ok(state.attr)
    }

    fn dc_attr_mut(&mut self, dc: u32) -> Result<&mut DcAttr, GdiError> {
        let index = self.dcs.iter().position(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?;
        self.dcs[index].1.ensure_active()?;
        Ok(&mut self.dcs[index].1.attr)
    }

    /// The client-visible fields as this context holds them now. # C: O(DCs)
    pub fn page_attr(&self, dc: u32) -> Result<PageAttr, GdiError> { Ok(self.dc_attr(dc)?.page) }

    /// Take the client-visible fields from the context's client record before
    /// an operation that reads them: the record is their store. # C: O(DCs)
    pub fn load_page(&mut self, dc: u32, page: PageAttr) -> Result<(), GdiError> {
        let index = self.dcs.iter().position(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?;
        self.dcs[index].1.ensure_active()?;
        let attr = &mut self.dcs[index].1.attr;
        if attr.page != page {
            attr.page = page;
            attr.update_xforms();
            self.dcs[index].1.paths.arc_clockwise = page.arc_direction == crate::win32_gdi::AD_CLOCKWISE;
        }
        Ok(())
    }

    /// Install a mapping mode, reporting the one it replaced; an unknown mode
    /// changes nothing and is refused with the previous mode. # C: O(DCs)
    pub fn set_map_mode(&mut self, dc: u32, mode: u32, device: DeviceGeometry) -> Result<u32, (u32, GdiError)> {
        let attr = self.dc_attr_mut(dc).map_err(|error| (0, error))?;
        let previous = attr.page.map_mode;
        if attr.set_map_mode(mode, device) { Ok(previous) } else { Err((previous, GdiError::InvalidDimensions)) }
    }

    /// Install a graphics mode, reporting the one it replaced. The same mode
    /// is always admitted; otherwise only compatible and advanced exist.
    /// Returning to compatible keeps the world transform. # C: O(DCs)
    pub fn set_graphics_mode(&mut self, dc: u32, mode: u32) -> Result<u32, (u32, GdiError)> {
        let attr = self.dc_attr_mut(dc).map_err(|error| (0, error))?;
        let previous = attr.page.graphics_mode;
        if mode != previous && (mode == 0 || mode > GM_ADVANCED) { return Err((previous, GdiError::InvalidDimensions)); }
        attr.page.graphics_mode = mode;
        Ok(previous)
    }

    /// Install a binary raster operation, reporting the one it replaced; the
    /// value is stored as given. # C: O(DCs)
    pub fn set_rop2(&mut self, dc: u32, rop: u32) -> Result<u32, GdiError> {
        let attr = self.dc_attr_mut(dc)?;
        Ok(core::mem::replace(&mut attr.page.rop_mode, rop))
    }

    /// Report the previous layout and install the new one. Right-to-left
    /// layout forces the anisotropic mapping mode. # C: O(DCs)
    pub fn set_layout(&mut self, dc: u32, layout: u32) -> Result<u32, GdiError> {
        let attr = self.dc_attr_mut(dc)?;
        let previous = attr.page.layout;
        attr.page.layout = layout;
        if layout != previous {
            if layout & LAYOUT_RTL != 0 { attr.page.map_mode = MM_ANISOTROPIC; }
            attr.update_xforms();
        }
        Ok(previous)
    }

    /// Read the miter limit. # C: O(DCs)
    pub fn miter_limit(&self, dc: u32) -> Result<f32, GdiError> { Ok(self.dc_attr(dc)?.page.miter_limit) }

    /// Install a miter limit, reporting the previous one. The argument arrives
    /// as the raw bit pattern of a single-precision float. # C: O(DCs)
    pub fn set_miter_limit(&mut self, dc: u32, limit_bits: u32) -> Result<f32, GdiError> {
        let attr = self.dc_attr_mut(dc)?;
        let previous = attr.page.miter_limit;
        attr.page.miter_limit = f32::from_bits(limit_bits);
        Ok(previous)
    }

    /// Report one of the four coordinate-space transforms. # C: O(DCs)
    pub fn dc_transform(&self, dc: u32, which: u32) -> Result<Xform, GdiError> {
        self.dc_attr(dc)?.get_transform(which).ok_or(GdiError::InvalidDimensions)
    }

    /// Modify the world transform and rebuild the derived transforms. # C: O(DCs)
    pub fn modify_world_transform(&mut self, dc: u32, xform: Option<Xform>, mode: u32) -> Result<(), GdiError> {
        if self.dc_attr_mut(dc)?.modify_world_transform(xform, mode) { Ok(()) } else { Err(GdiError::InvalidDimensions) }
    }

    /// Transform a point run in place. # C: O(DCs + N_points)
    pub fn transform_points(&self, dc: u32, mode: u32, points: &mut [Point]) -> Result<(), GdiError> {
        if self.dc_attr(dc)?.transform_points(mode, points) { Ok(()) } else { Err(GdiError::InvalidDimensions) }
    }

    /// Move the viewport origin by `delta` and recompute the mapping, reporting
    /// the origin before the move. # C: O(DCs)
    pub fn offset_viewport_org(&mut self, dc: u32, delta: (i32, i32), device: DeviceGeometry) -> Result<Point, GdiError> {
        let attr = self.dc_attr_mut(dc)?;
        let previous = attr.page.vport_org;
        attr.page.vport_org = Point { x: previous.x.wrapping_add(delta.0), y: previous.y.wrapping_add(delta.1) };
        attr.compute_xform_coefficients(device);
        Ok(previous)
    }

    /// Install a viewport origin and recompute the mapping, reporting the
    /// origin it replaced. # C: O(DCs)
    pub fn set_viewport_org(&mut self, dc: u32, origin: Point, device: DeviceGeometry) -> Result<Point, GdiError> {
        let attr = self.dc_attr_mut(dc)?;
        let previous = attr.page.vport_org;
        attr.page.vport_org = origin;
        attr.compute_xform_coefficients(device);
        Ok(previous)
    }

    /// Recompute the mapping coefficients. # C: O(DCs)
    pub fn compute_xform_coefficients(&mut self, dc: u32, device: DeviceGeometry) -> Result<(), GdiError> {
        self.dc_attr_mut(dc)?.compute_xform_coefficients(device);
        Ok(())
    }

    /// Scale the viewport extent, reporting the extent before the change. # C: O(DCs)
    pub fn scale_viewport_ext(&mut self, dc: u32, ratio: [i32; 4], device: DeviceGeometry) -> Result<Size, (Size, GdiError)> {
        match self.dc_attr_mut(dc) {
            Err(error) => Err((Size::default(), error)),
            Ok(attr) => attr.scale_viewport_ext(ratio, device).map_err(|previous| (previous, GdiError::InvalidDimensions)),
        }
    }

    /// Scale the window extent, reporting the extent before the change. # C: O(DCs)
    pub fn scale_window_ext(&mut self, dc: u32, ratio: [i32; 4], device: DeviceGeometry) -> Result<Size, (Size, GdiError)> {
        match self.dc_attr_mut(dc) {
            Err(error) => Err((Size::default(), error)),
            Ok(attr) => attr.scale_window_ext(ratio, device).map_err(|previous| (previous, GdiError::InvalidDimensions)),
        }
    }

    /// Override the resolution and physical size the mapping modes read. # C: O(DCs)
    pub fn set_virtual_resolution(&mut self, dc: u32, res: Size, size: Size) -> Result<(), GdiError> {
        if self.dc_attr_mut(dc)?.set_virtual_resolution(res, size) { Ok(()) } else { Err(GdiError::InvalidDimensions) }
    }

    /// Read the accumulated drawing bounds. # C: O(DCs)
    pub fn get_bounds_rect(&mut self, dc: u32, want_rect: bool, flags: u32) -> Result<(u32, Option<Rect>), GdiError> {
        Ok(self.dc_attr_mut(dc)?.get_bounds_rect(want_rect, flags))
    }

    /// Change bounds accumulation. # C: O(DCs)
    pub fn set_bounds_rect(&mut self, dc: u32, rect: Option<Rect>, flags: u32) -> Result<u32, GdiError> {
        Ok(self.dc_attr_mut(dc)?.set_bounds_rect(rect, flags))
    }

    /// Claim a pixel format for a device context. The first claim wins; a later
    /// claim succeeds only when it names the same format. # C: O(DCs)
    pub fn set_pixel_format(&mut self, dc: u32, format: i32) -> Result<bool, GdiError> {
        let attr = self.dc_attr_mut(dc)?;
        if attr.pixel_format == 0 { attr.pixel_format = format; return Ok(true); }
        Ok(attr.pixel_format == format)
    }

    /// Reset a device context to its initial attribute state, dropping every
    /// saved level with it. # C: O(DCs + levels)
    pub fn reset_dc_state(&mut self, dc: u32) -> Result<(), GdiError> {
        let index = self.dcs.iter().position(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?;
        let state = &mut self.dcs[index].1;
        state.attr.reset();
        state.saved.clear();
        state.clip = None;
        Ok(())
    }
}

#[cfg(test)]
impl GdiManager {
    /// Mutable attribute access for tests that must stage a state the public
    /// ordinals cannot reach directly.
    pub(crate) fn dc_attr_mut_for_test(&mut self, dc: u32) -> &mut DcAttr { self.dc_attr_mut(dc).expect("test device context") }
}

#[cfg(test)]
#[path = "tests/attrs.rs"]
mod tests;
#[cfg(test)]
#[path = "tests/page_fields.rs"]
mod page_fields;
