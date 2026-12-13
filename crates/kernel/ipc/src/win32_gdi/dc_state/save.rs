//! The save/restore stack: one level per SaveDC, unwound by RestoreDC.
use super::{DcAttr, GdiError, GdiManager, TextAttributes};
use super::SavedDrawing;
use crate::win32_gdi::PathState;
use crate::win32_window::PaintRegion;

/// Everything one saved level restores. The visible region is deliberately not
/// part of it: a saved level never changes which pixels a context can reach.
#[derive(Clone, Debug, PartialEq)]
pub struct SavedDc {
    drawing: Option<SavedDrawing>,
    paths: PathState,
    justification: (i32, i32),
    pub attr: DcAttr,
    pub text: TextAttributes,
    pub font: Option<u32>,
    pub brush: Option<u32>,
    pub pen: u32,
    pub dc_brush_color: u32,
    pub dc_pen_color: u32,
    pub clip: Option<PaintRegion>,
    pub meta_clip: Option<PaintRegion>,
}

impl GdiManager {
    /// Push one level and report its one-based depth; zero reports failure.
    /// # C: O(DCs + path points + clip rectangles)
    pub fn save_dc(&mut self, dc: u32) -> Result<u32, GdiError> {
        self.save_dc_with_drawing(dc, None)
    }

    /// Save mapped client fields alongside kernel state in the same level.
    /// # C: O(DCs + path points + clip rectangles)
    pub fn save_dc_with_drawing(&mut self, dc: u32, drawing: Option<SavedDrawing>) -> Result<u32, GdiError> {
        let state = &mut self.dcs.iter_mut().find(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.ensure_active()?;
        state.saved.try_reserve(1).map_err(|_| GdiError::HandleLimit)?;
        let paths = PathState {
            open: state.paths.open.as_ref().map(|p| p.try_snapshot()).transpose()?,
            closed: state.paths.closed.as_ref().map(|p| p.try_snapshot()).transpose()?,
            poly_fill_mode: state.paths.poly_fill_mode, arc_clockwise: state.paths.arc_clockwise,
        };
        let snapshot = |clip: &Option<PaintRegion>| clip.as_ref().map(PaintRegion::try_snapshot)
            .transpose().map_err(|_| GdiError::HandleLimit);
        let level = SavedDc { drawing, paths, justification: state.justification,
            attr: state.attr, text: state.text, font: state.font, brush: state.brush,
            pen: state.pen, dc_brush_color: state.dc_brush_color, dc_pen_color: state.dc_pen_color,
            clip: snapshot(&state.clip)?, meta_clip: snapshot(&state.meta_clip)? };
        state.saved.push(level);
        state.attr.page.save_level = state.saved.len() as u32;
        Ok(state.attr.page.save_level)
    }

    /// Restore a saved level, discarding it and every level above it. A
    /// negative level counts back from the current depth; zero, or a magnitude
    /// past the current depth, is refused. # C: O(DCs + discarded levels)
    pub fn restore_dc(&mut self, dc: u32, level: i32) -> Result<(), GdiError> {
        self.restore_dc_with_drawing(dc, level).map(|_| ())
    }

    /// Return the client fields for publication after releasing the state lock.
    /// # C: O(DCs + discarded levels)
    pub fn restore_dc_with_drawing(&mut self, dc: u32, level: i32) -> Result<Option<SavedDrawing>, GdiError> {
        let state = &mut self.dcs.iter_mut().find(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.ensure_active()?;
        // The projected depth is writable by the client. Only the owned
        // stack can supply a valid index for drain.
        let depth = state.saved.len() as i32;
        if level == 0 || level.saturating_abs() > depth { return Err(GdiError::InvalidDimensions); }
        let level = if level < 0 { depth + level + 1 } else { level };
        let restored = state.saved.drain(level as usize - 1..).next().ok_or(GdiError::NoSuchObject)?;
        // The visible rectangle belongs to the surface, so a saved level never
        // moves it; the pixel format likewise outlives the level that saw it.
        let vis_rect = state.attr.vis_rect;
        let pixel_format = state.attr.pixel_format;
        // Bounds track output over time, including drawing after SaveDC.
        let DcAttr { bounds, bounds_enabled, .. } = state.attr;
        state.attr = DcAttr { vis_rect, pixel_format, bounds, bounds_enabled, ..restored.attr };
        state.attr.page.save_level = level as u32 - 1;
        state.paths = restored.paths;
        state.justification = restored.justification;
        state.text = restored.text;
        state.font = restored.font;
        state.brush = restored.brush;
        state.pen = restored.pen;
        state.dc_brush_color = restored.dc_brush_color;
        state.dc_pen_color = restored.dc_pen_color;
        state.clip = restored.clip;
        state.meta_clip = restored.meta_clip;
        state.attr.update_xforms();
        self.collect_deleted_pens();
        Ok(restored.drawing)
    }

    /// Drop every saved level, as a device-context reset does. # C: O(levels)
    pub fn clear_saved_dc(&mut self, dc: u32) -> Result<(), GdiError> {
        let (_, state) = self.dcs.iter_mut().find(|(handle, _)| *handle == dc).ok_or(GdiError::NoSuchObject)?;
        state.saved.clear();
        state.attr.page.save_level = 0;
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/save.rs"]
mod tests;
