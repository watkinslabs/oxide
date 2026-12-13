//! Enhanced metafiles accumulate inclusive device coordinates in DC_ATTR.
//! Raster bounds use exclusive edges and a different reset lifetime.
use super::{DcKind, GdiError, GdiManager, Point, Rect, GM_COMPATIBLE};
use syscall::nt_gdi_client::{dc, DC_ATTR_SIZE};

#[derive(Clone, Copy)]
pub enum EmfPrimitive {
    Pixel(Point),
    LineTo(Point),
    Rectangle(Rect),
}

impl GdiManager {
    /// The client already emitted the record. Account for its geometry without
    /// allocating a raster. An open path defers its bounds until it is drawn.
    /// # C: O(DCs) plus amortized path insertion
    pub fn record_emf(&mut self, handle: u32, op: EmfPrimitive, bytes: &[u8; DC_ATTR_SIZE])
        -> Result<Option<Rect>, GdiError> {
        if self.dc_kind(handle)? != DcKind::EnhMetafile { return Err(GdiError::NoSuchObject); }
        let attr = self.dc_attr(handle)?;
        let long = |at: usize| i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let (a, b) = match op {
            EmfPrimitive::Pixel(p) => (p, p),
            EmfPrimitive::LineTo(p) => {
                if self.path_recording(handle)? {
                    self.logical_line_to(handle, (p.x, p.y), None)?;
                    return Ok(None);
                }
                let (x, y) = (long(dc::CUR_POS), long(dc::CUR_POS + 4));
                (Point { x: x.min(p.x), y: y.min(p.y) }, Point { x: x.max(p.x), y: y.max(p.y) })
            }
            EmfPrimitive::Rectangle(r) => {
                if self.path_recording(handle)? {
                    self.rectangle_with_pen(handle, r, None)?;
                    return Ok(None);
                }
                if r.left == r.right || r.top == r.bottom { return Err(GdiError::InvalidDimensions); }
                let inset = i32::from(attr.page.graphics_mode == GM_COMPATIBLE);
                (Point { x: r.left.min(r.right), y: r.top.min(r.bottom) },
                 Point { x: r.left.max(r.right) - inset, y: r.top.max(r.bottom) - inset })
            }
        };
        let (a, b) = (attr.lp_to_dp(a), attr.lp_to_dp(b));
        let mut bounds = Rect { left: a.x.min(b.x), top: a.y.min(b.y), right: a.x.max(b.x), bottom: a.y.max(b.y) };
        let off = dc::EMF_BOUNDS;
        let old = Rect { left: long(off), top: long(off + 4), right: long(off + 8), bottom: long(off + 12) };
        if old.left <= old.right {
            bounds.left = bounds.left.min(old.left);
            bounds.top = bounds.top.min(old.top);
            bounds.right = bounds.right.max(old.right);
            bounds.bottom = bounds.bottom.max(old.bottom);
        }
        Ok((bounds != old).then_some(bounds))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirrored_rectangles_and_inclusive_pixels_merge_in_device_space() {
        let mut gdi = GdiManager::new();
        let dc = gdi.create_metafile_dc().unwrap();
        let mut bytes = [0u8; DC_ATTR_SIZE];
        bytes[dc::EMF_BOUNDS + 8..dc::EMF_BOUNDS + 16].fill(0xff);
        let mut page = gdi.page_attr(dc).unwrap();
        page.vport_org = Point { x: 5, y: -2 };
        page.vport_ext.cx = -1;
        gdi.load_page(dc, page).unwrap();
        let rect = Rect { left: 20, top: 20, right: 10, bottom: 10 };
        assert_eq!(gdi.record_emf(dc, EmfPrimitive::Rectangle(rect), &bytes),
            Ok(Some(Rect { left: -14, top: 8, right: -5, bottom: 17 })));
        bytes[dc::EMF_BOUNDS..dc::EMF_BOUNDS + 16].fill(0);
        assert_eq!(gdi.record_emf(dc, EmfPrimitive::Pixel(Point { x: 10, y: 12 }), &bytes),
            Ok(Some(Rect { left: -5, top: 0, right: 0, bottom: 10 })));
    }

    #[test]
    fn open_paths_defer_line_bounds_and_regular_dcs_reject_recording() {
        let mut gdi = GdiManager::new();
        let dc = gdi.create_metafile_dc().unwrap();
        let memory = gdi.create_dc(10, 10).unwrap();
        let mut bytes = [0u8; DC_ATTR_SIZE];
        bytes[dc::CUR_POS] = 15;
        bytes[dc::EMF_BOUNDS + 8..dc::EMF_BOUNDS + 16].fill(0xff);
        let line = EmfPrimitive::LineTo(Point { x: -5, y: 10 });
        assert_eq!(gdi.record_emf(memory, line, &bytes), Err(GdiError::NoSuchObject));
        assert_eq!(gdi.record_emf(dc, line, &bytes),
            Ok(Some(Rect { left: -5, top: 0, right: 15, bottom: 10 })));
        gdi.begin_path(dc).unwrap();
        assert_eq!(gdi.record_emf(dc, line, &bytes), Ok(None));
        gdi.end_path(dc).unwrap();
        assert_eq!(gdi.path_points(dc).unwrap().0.len(), 2);
    }
}
