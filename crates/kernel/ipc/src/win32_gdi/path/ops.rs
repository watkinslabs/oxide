//! DC-level path operations: open, close, query, convert and discard; 31fk§8.
use super::{flatten, record::{self, GdiPath}, DeviceContext, GdiError, GdiManager};
use super::super::DcKind;
use crate::win32_gdi::region::scan::Point;
use crate::win32_window::PaintRegion;

pub const ALTERNATE: i32 = 1;
pub const WINDING: i32 = 2;

fn device_point(attr: &crate::win32_gdi::DcAttr, point: Point) -> Point {
    let point = attr.lp_to_dp(crate::win32_gdi::xform::Point { x: point.x, y: point.y });
    Point { x: point.x, y: point.y }
}

fn path_corners(attr: &crate::win32_gdi::DcAttr, rect: (i32, i32, i32, i32)) -> Option<[Point; 2]> {
    let first = device_point(attr, Point { x: rect.0, y: rect.1 });
    let second = device_point(attr, Point { x: rect.2, y: rect.3 });
    let mut corners = [
        Point { x: first.x.min(second.x), y: first.y.min(second.y) },
        Point { x: first.x.max(second.x), y: first.y.max(second.y) },
    ];
    if attr.page.graphics_mode == crate::win32_gdi::GM_COMPATIBLE
        && (corners[0].x == corners[1].x || corners[0].y == corners[1].y) { return None; }
    if attr.page.graphics_mode == crate::win32_gdi::GM_COMPATIBLE {
        corners[1].x -= 1;
        corners[1].y -= 1;
    }
    Some(corners)
}

fn outline_point(attr: &crate::win32_gdi::DcAttr, origin: Point, bytes: &[u8], offset: usize) -> Option<Point> {
    let x = i32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?);
    let y = i32::from_le_bytes(bytes.get(offset + 4..offset + 8)?.try_into().ok()?);
    Some(device_point(attr, Point { x: origin.x + ((x + 0x8000) >> 16), y: origin.y - ((y + 0x8000) >> 16) }))
}

impl GdiManager {
    /// Opening discards any closed path and starts recording at the current position. # C: O(DCs)
    pub fn begin_path(&mut self, dc: u32) -> Result<(), GdiError> {
        self.pending_emf_paths.retain(|handle| *handle != dc);
        let state = self.path_dc_mut(dc)?;
        let pos = Point { x: state.text.current_position.0, y: state.text.current_position.1 };
        state.paths.closed = None;
        state.paths.open = Some(GdiPath::open(pos));
        Ok(())
    }

    /// Ending without an open recording fails and leaves no path behind. # C: O(DCs)
    pub fn end_path(&mut self, dc: u32) -> Result<(), GdiError> {
        {
            let state = self.path_dc_mut(dc)?;
            let path = state.paths.open.take().ok_or(GdiError::InvalidDimensions)?;
            state.paths.closed = Some(path);
        }
        if DcKind::of_handle(dc) == Some(DcKind::EnhMetafile) {
            self.pending_emf_paths.try_reserve(1).map_err(|_| GdiError::HandleLimit)?;
            if !self.pending_emf_paths.contains(&dc) { self.pending_emf_paths.push(dc); }
        }
        Ok(())
    }

    /// Aborting discards both the open recording and any closed path. # C: O(DCs)
    pub fn abort_path(&mut self, dc: u32) -> Result<(), GdiError> {
        self.pending_emf_paths.retain(|handle| *handle != dc);
        let state = self.path_dc_mut(dc)?;
        state.paths.open = None; state.paths.closed = None;
        Ok(())
    }

    /// Closing a figure requires an open recording, never a finished path. # C: O(DCs)
    pub fn close_figure(&mut self, dc: u32) -> Result<(), GdiError> {
        let state = self.path_dc_mut(dc)?;
        let path = state.paths.open.as_mut().ok_or(GdiError::InvalidDimensions)?;
        if !path.is_empty() { path.close_figure(); }
        Ok(())
    }

    /// Read the closed path; an open recording is not a readable path. # C: O(DCs)
    pub fn path_points(&self, dc: u32) -> Result<(&[Point], &[u8]), GdiError> {
        let path = self.path_dc_ref(dc)?.paths.closed.as_ref().ok_or(GdiError::InvalidDimensions)?;
        Ok((path.points(), path.flags()))
    }

    /// Replace the closed path with its Bezier-free equivalent. # C: O(N_points + output points)
    pub fn flatten_path(&mut self, dc: u32) -> Result<(), GdiError> {
        let state = self.path_dc_mut(dc)?;
        let path = state.paths.closed.as_ref().ok_or(GdiError::InvalidDimensions)?;
        let flat = flatten::flatten(path)?;
        state.paths.closed = Some(flat);
        Ok(())
    }

    /// Replace the closed path with its selected-pen outline. # C: O(N_points)
    pub fn widen_path(&mut self, dc: u32) -> Result<(), GdiError> {
        let attr = self.dc_attr(dc)?;
        let pen = self.selected_pen(dc)?;
        let state = self.path_dc_mut(dc)?;
        let path = state.paths.closed.as_ref().ok_or(GdiError::InvalidDimensions)?;
        let flat = flatten::flatten(path)?;
        let widened = super::super::pen::wide::outline_path(&flat, &pen, &attr)?;
        state.paths.closed = Some(widened);
        Ok(())
    }

    /// Convert and consume the owner path. An enhanced-metafile driver keeps
    /// its client record available for the following EMF draw call. # C: O(scan conversion)
    pub fn path_to_region(&mut self, dc: u32) -> Result<PaintRegion, GdiError> {
        let mode = self.path_dc_ref(dc)?.paths.poly_fill_mode;
        let path = {
            let state = self.path_dc_mut(dc)?;
            state.paths.closed.take().ok_or(GdiError::InvalidDimensions)?
        };
        if DcKind::of_handle(dc) != Some(DcKind::EnhMetafile) {
            self.pending_emf_paths.retain(|handle| *handle != dc);
        }
        let flat = flatten::flatten(&path)?;
        flatten::to_region(&flat, mode)
    }

    /// Drawing operations consume the closed path exactly as a conversion does. # C: O(DCs)
    pub fn discard_path(&mut self, dc: u32) -> Result<(), GdiError> {
        {
            let state = self.path_dc_mut(dc)?;
            if state.paths.closed.is_none() { return Err(GdiError::InvalidDimensions); }
            state.paths.closed = None;
        }
        self.pending_emf_paths.retain(|handle| *handle != dc);
        Ok(())
    }

    /// Record a device-space move while a path is open. # C: O(DCs)
    pub fn path_move_to(&mut self, dc: u32, x: i32, y: i32) -> Result<bool, GdiError> {
        let state = self.path_dc_mut(dc)?;
        let Some(path) = state.paths.open.as_mut() else { return Ok(false); };
        path.move_to(Point { x, y }); Ok(true)
    }

    /// Record the DC's current position as the beginning of a new path stroke.
    /// # C: O(DCs)
    pub fn path_record_move_to(&mut self, dc: u32, x: i32, y: i32) -> Result<bool, GdiError> {
        let state = self.path_dc_mut(dc)?;
        let Some(path) = state.paths.open.as_mut() else { return Ok(false); };
        path.record_move_to(Point { x, y })?; Ok(true)
    }

    /// Record a device-space line while a path is open. # C: O(DCs)
    pub fn path_line_to(&mut self, dc: u32, x: i32, y: i32) -> Result<bool, GdiError> {
        let state = self.path_dc_mut(dc)?;
        let Some(path) = state.paths.open.as_mut() else { return Ok(false); };
        path.line_to(&[Point { x, y }], record::PT_LINETO)?; Ok(true)
    }

    /// Record cubic arc controls, joining the first point or starting a figure. # C: O(segments)
    pub fn path_curve_run(&mut self, dc: u32, start: Point, controls: &[Point], join: bool,
        close: bool) -> Result<bool, GdiError> {
        if controls.is_empty() || controls.len() % 3 != 0 { return Err(GdiError::InvalidDimensions); }
        let state = self.path_dc_mut(dc)?;
        let Some(path) = state.paths.open.as_mut() else { return Ok(false); };
        if join { path.line_to(&[start], record::PT_LINETO)?; }
        else { path.record_move_to(start)?; }
        let segments = controls.len() / 3;
        for (index, points) in controls.chunks_exact(3).enumerate() {
            path.bezier_to(points, close && index + 1 == segments)?;
        }
        Ok(true)
    }

    /// Record cubic controls as a fresh stroke beginning with an explicit move. # C: O(segments)
    pub fn path_curve_new_stroke(&mut self, dc: u32, start: Point, controls: &[Point],
        close: bool) -> Result<bool, GdiError> {
        if controls.is_empty() || controls.len() % 3 != 0 { return Err(GdiError::InvalidDimensions); }
        let state = self.path_dc_mut(dc)?;
        let Some(path) = state.paths.open.as_mut() else { return Ok(false); };
        path.record_move_to(start)?;
        let segments = controls.len() / 3;
        for (index, points) in controls.chunks_exact(3).enumerate() {
            path.bezier_to(points, close && index + 1 == segments)?;
        }
        Ok(true)
    }

    /// Record a closed rectangle figure while a path is open. # C: O(DCs)
    pub fn path_rectangle(&mut self, dc: u32, left: i32, top: i32, right: i32, bottom: i32) -> Result<bool, GdiError> {
        let attr = self.dc_attr(dc)?;
        let clockwise = self.path_dc_ref(dc)?.paths.arc_clockwise;
        let state = self.path_dc_mut(dc)?;
        let Some(path) = state.paths.open.as_mut() else { return Ok(false); };
        let Some(corners) = path_corners(&attr, (left, top, right, bottom)) else { return Ok(true); };
        let mut points = [
            Point { x: corners[1].x, y: corners[0].y }, corners[0],
            Point { x: corners[0].x, y: corners[1].y }, corners[1],
        ];
        if clockwise { points.reverse(); }
        for (index, point) in points.into_iter().enumerate() {
            path.push_raw(point, if index == 0 { record::PT_MOVETO } else { record::PT_LINETO })?;
        }
        path.close_figure(); Ok(true)
    }

    /// Append native GGO_BEZIER polygon records to an open GDI path. # C: O(outline bytes)
    pub fn path_glyph_outline(&mut self, dc: u32, origin: Point, bytes: &[u8]) -> Result<bool, GdiError> {
        let attr = self.dc_attr(dc)?;
        let state = self.path_dc_mut(dc)?;
        let Some(path) = state.paths.open.as_mut() else { return Ok(false); };
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            let end = cursor.checked_add(u32::from_le_bytes(bytes.get(cursor..cursor + 4).ok_or(GdiError::InvalidDimensions)?.try_into().unwrap()) as usize)
                .ok_or(GdiError::InvalidDimensions)?;
            if end > bytes.len() || end < cursor + 24
                || u32::from_le_bytes(bytes[cursor + 4..cursor + 8].try_into().unwrap()) != 24 { return Err(GdiError::InvalidDimensions); }
            let start = outline_point(&attr, origin, bytes, cursor + 8).ok_or(GdiError::InvalidDimensions)?;
            path.record_move_to(start)?;
            cursor += 24;
            while cursor < end {
                if cursor + 4 > end { return Err(GdiError::InvalidDimensions); }
                let kind = u16::from_le_bytes(bytes[cursor..cursor + 2].try_into().unwrap());
                let count = usize::from(u16::from_le_bytes(bytes[cursor + 2..cursor + 4].try_into().unwrap()));
                cursor += 4;
                if count == 0 || cursor.checked_add(count.checked_mul(8).ok_or(GdiError::InvalidDimensions)?).ok_or(GdiError::InvalidDimensions)? > end { return Err(GdiError::InvalidDimensions); }
                match kind {
                    1 => for _ in 0..count {
                        let point = outline_point(&attr, origin, bytes, cursor).ok_or(GdiError::InvalidDimensions)?;
                        path.line_to(&[point], record::PT_LINETO)?; cursor += 8;
                    },
                    3 if count % 3 == 0 => {
                        for _ in 0..count / 3 {
                            let mut controls = [Point { x: 0, y: 0 }; 3];
                            for point in &mut controls {
                                *point = outline_point(&attr, origin, bytes, cursor).ok_or(GdiError::InvalidDimensions)?;
                                cursor += 8;
                            }
                            path.bezier_to(&controls, false)?;
                        }
                    }
                    _ => return Err(GdiError::InvalidDimensions),
                }
            }
            path.close_figure();
        }
        Ok(true)
    }

    /// Record the cubic control points used by the native rounded-rectangle path.
    pub fn path_round_rect(&mut self, dc: u32, rect: (i32, i32, i32, i32), ellipse_width: i32, ellipse_height: i32) -> Result<bool, GdiError> {
        let attr = self.dc_attr(dc)?;
        let clockwise = self.path_dc_ref(dc)?.paths.arc_clockwise;
        let Some(corners) = path_corners(&attr, rect) else { return Ok(true); };
        if ellipse_width == 0 || ellipse_height == 0 { return self.path_rectangle(dc, rect.0, rect.1, rect.2, rect.3); }
        let origin = device_point(&attr, Point { x: 0, y: 0 });
        let extent = device_point(&attr, Point { x: ellipse_width, y: ellipse_height });
        let width = (extent.x - origin.x).abs().min(corners[1].x - corners[0].x);
        let height = (extent.y - origin.y).abs().min(corners[1].y - corners[0].y);
        const FACTOR: f64 = 0.55428475;
        let (width, height) = (f64::from(width) / 2.0, f64::from(height) / 2.0);
        let round = |value: f64| crate::win32_gdi::gdi_round(value);
        let mut points = [
            Point { x: corners[1].x, y: corners[0].y + round(height) },
            Point { x: corners[1].x, y: corners[0].y + round(height * (1.0 - FACTOR)) },
            Point { x: corners[1].x - round(width * (1.0 - FACTOR)), y: corners[0].y },
            Point { x: corners[1].x - round(width), y: corners[0].y },
            Point { x: corners[0].x + round(width), y: corners[0].y },
            Point { x: corners[0].x + round(width * (1.0 - FACTOR)), y: corners[0].y },
            Point { x: corners[0].x, y: corners[0].y + round(height * (1.0 - FACTOR)) },
            Point { x: corners[0].x, y: corners[0].y + round(height) },
            Point { x: corners[0].x, y: corners[1].y - round(height) },
            Point { x: corners[0].x, y: corners[1].y - round(height * (1.0 - FACTOR)) },
            Point { x: corners[0].x + round(width * (1.0 - FACTOR)), y: corners[1].y },
            Point { x: corners[0].x + round(width), y: corners[1].y },
            Point { x: corners[1].x - round(width), y: corners[1].y },
            Point { x: corners[1].x - round(width * (1.0 - FACTOR)), y: corners[1].y },
            Point { x: corners[1].x, y: corners[1].y - round(height * (1.0 - FACTOR)) },
            Point { x: corners[1].x, y: corners[1].y - round(height) },
        ];
        if clockwise { points.reverse(); }
        let state = self.path_dc_mut(dc)?;
        let path = state.paths.open.as_mut().ok_or(GdiError::InvalidDimensions)?;
        for (index, point) in points.into_iter().enumerate() {
            let flag = match index { 0 => record::PT_MOVETO, 4 | 8 | 12 => record::PT_LINETO, _ => record::PT_BEZIERTO };
            path.push_raw(point, flag)?;
        }
        path.close_figure(); Ok(true)
    }

    /// Record the cubic control points used by the native ellipse path.
    pub fn path_ellipse(&mut self, dc: u32, rect: (i32, i32, i32, i32)) -> Result<bool, GdiError> {
        let attr = self.dc_attr(dc)?;
        let clockwise = self.path_dc_ref(dc)?.paths.arc_clockwise;
        let Some(corners) = path_corners(&attr, rect) else { return Ok(true); };
        const FACTOR: f64 = 0.55428475;
        let (width, height) = (f64::from(corners[1].x - corners[0].x) / 2.0, f64::from(corners[1].y - corners[0].y) / 2.0);
        let round = |value: f64| crate::win32_gdi::gdi_round(value);
        let mut points = [
            Point { x: corners[1].x, y: corners[0].y + round(height) },
            Point { x: corners[1].x, y: corners[0].y + round(height * (1.0 - FACTOR)) },
            Point { x: corners[1].x - round(width * (1.0 - FACTOR)), y: corners[0].y },
            Point { x: corners[0].x + round(width), y: corners[0].y },
            Point { x: corners[0].x + round(width * (1.0 - FACTOR)), y: corners[0].y },
            Point { x: corners[0].x, y: corners[0].y + round(height * (1.0 - FACTOR)) },
            Point { x: corners[0].x, y: corners[0].y + round(height) },
            Point { x: corners[0].x, y: corners[1].y - round(height * (1.0 - FACTOR)) },
            Point { x: corners[0].x + round(width * (1.0 - FACTOR)), y: corners[1].y },
            Point { x: corners[0].x + round(width), y: corners[1].y },
            Point { x: corners[1].x - round(width * (1.0 - FACTOR)), y: corners[1].y },
            Point { x: corners[1].x, y: corners[1].y - round(height * (1.0 - FACTOR)) },
            Point { x: corners[1].x, y: corners[1].y - round(height) },
        ];
        if clockwise { points.reverse(); }
        let state = self.path_dc_mut(dc)?;
        let path = state.paths.open.as_mut().ok_or(GdiError::InvalidDimensions)?;
        for (index, point) in points.into_iter().enumerate() {
            path.push_raw(point, if index == 0 { record::PT_MOVETO } else { record::PT_BEZIERTO })?;
        }
        path.close_figure(); Ok(true)
    }

    fn path_dc_mut(&mut self, dc: u32) -> Result<&mut DeviceContext, GdiError> {
        Ok(&mut self.dcs.iter_mut().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1)
    }
    fn path_dc_ref(&self, dc: u32) -> Result<&DeviceContext, GdiError> {
        Ok(&self.dcs.iter().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1)
    }

    /// Record a validated PolyDraw run without flattening its Bezier controls.
    /// # C: O(points)
    pub fn path_poly_draw(&mut self, dc: u32, points: &[crate::win32_gdi::xform::Point], types: &[u8]) -> Result<bool, GdiError> {
        let attr = self.dc_attr(dc)?;
        let state = self.path_dc_mut(dc)?;
        let Some(path) = state.paths.open.as_mut() else { return Ok(false); };
        let device = |point: crate::win32_gdi::xform::Point| {
            let point = attr.lp_to_dp(point);
            Point { x: point.x, y: point.y }
        };
        let start = path.position();
        let start_len = path.len();
        let result = (|| {
            let mut index = 0;
            let mut previous_kind = None;
            while index < points.len() {
            let kind = types[index] & !record::PT_CLOSEFIGURE;
            let close = types[index] & record::PT_CLOSEFIGURE != 0;
            if kind == record::PT_MOVETO && close { return Err(GdiError::InvalidDimensions); }
            if kind == record::PT_LINETO && close
                && index + 1 < types.len()
                && types[index + 1] & !record::PT_CLOSEFIGURE != record::PT_MOVETO { return Err(GdiError::InvalidDimensions); }
            if kind == record::PT_MOVETO && previous_kind == Some(record::PT_MOVETO) {
                path.rollback_to(start_len, start);
            }
            match types[index] & !record::PT_CLOSEFIGURE {
                record::PT_MOVETO => path.record_move_to(device(points[index]))?,
                record::PT_LINETO => path.line_to(&[device(points[index])], types[index])?,
                record::PT_BEZIERTO => {
                    if index + 2 >= types.len()
                        || types[index + 1] & !record::PT_CLOSEFIGURE != record::PT_BEZIERTO
                        || types[index + 2] & !record::PT_CLOSEFIGURE != record::PT_BEZIERTO { return Err(GdiError::InvalidDimensions); }
                    let controls = [device(points[index]), device(points[index + 1]), device(points[index + 2])];
                    path.bezier_to(&controls, types[index + 2] & record::PT_CLOSEFIGURE != 0)?;
                    if types[index + 2] & record::PT_CLOSEFIGURE != 0
                        && index + 3 < types.len()
                        && types[index + 3] & !record::PT_CLOSEFIGURE != record::PT_MOVETO { return Err(GdiError::InvalidDimensions); }
                    if types[index + 2] & record::PT_CLOSEFIGURE != 0 { path.restart_after_close(); }
                    index += 2;
                }
                _ => return Err(GdiError::InvalidDimensions),
            }
            if types[index] & record::PT_CLOSEFIGURE != 0 && types[index] & !record::PT_CLOSEFIGURE == record::PT_LINETO {
                path.restart_after_close();
            }
                previous_kind = Some(kind);
                index += 1;
            }
            Ok(())
        })();
        if result.is_err() { path.move_to(start); }
        result.map(|_| true)
    }

    /// Recording is open between a begin and its matching end. # C: O(DCs)
    pub fn path_recording(&self, dc: u32) -> Result<bool, GdiError> { Ok(self.path_dc_ref(dc)?.paths.open.is_some()) }

    /// Read the open path cursor for a partially admitted PolyDraw. # C: O(DCs)
    pub fn path_position(&self, dc: u32) -> Result<Point, GdiError> {
        Ok(self.path_dc_ref(dc)?.paths.open.as_ref().ok_or(GdiError::InvalidDimensions)?.position())
    }

    /// Polygon fill mode selects between alternate parity and winding coverage. # C: O(DCs)
    pub fn set_poly_fill_mode(&mut self, dc: u32, mode: i32) -> Result<i32, GdiError> {
        if mode != ALTERNATE && mode != WINDING { return Err(GdiError::InvalidDimensions); }
        let state = self.path_dc_mut(dc)?;
        let previous = state.paths.poly_fill_mode;
        state.paths.poly_fill_mode = mode;
        Ok(previous)
    }

    /// # C: O(DCs)
    pub fn poly_fill_mode(&self, dc: u32) -> Result<i32, GdiError> { Ok(self.path_dc_ref(dc)?.paths.poly_fill_mode) }
}

#[cfg(test)]
#[path = "../tests/path_ops.rs"]
mod tests;
