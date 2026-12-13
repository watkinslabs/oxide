//! Canonical selected brushes and source-independent raster operations; 31fk§4.
use super::{GdiError, GdiManager};
use super::bitmap::BitmapPattern;
use super::stock::{StockDescription, StockStyle};
#[path = "brush/pattern.rs"]
mod pattern;
pub(super) use pattern::StoredFill;
pub use pattern::{SharedDcColors, Fill, hatch_rows, HS_DIAGCROSS, HS_API_MAX, OPAQUE};
#[path = "brush/logical.rs"]
mod logical;
#[path = "brush/dither.rs"]
mod dither;
pub(super) use dither::bayer;
pub use logical::{LogBrush, LOGBRUSH_BYTES, BS_HATCHED, BS_DIBPATTERN, BS_PATTERN, xrgb_colorref};

pub const TYPE_BRUSH: u32 = 0x10_0000;
const WHITE_BRUSH: u32 = 0;
const RGB_MASK: u32 = 0x00ff_ffff;
const PATTERN_MASK: u8 = 0x0f;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrushStyle { Solid(u32), Hollow, Pattern, Hatch { style: u32, color: u32 } }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Brush { pub style: BrushStyle, pattern: Option<BitmapPattern>, log: LogBrush, deleted: bool }

impl GdiManager {
    /// Store an XRGB solid brush in the process object owner. # C: O(1)
    pub fn create_solid_brush(&mut self, color: u32) -> Result<u32, GdiError> {
        self.create_brush(BrushStyle::Solid(color & RGB_MASK))
    }

    /// A solid brush keeps the COLORREF it was created with, high byte
    /// included, for its logical record. # C: O(1)
    pub fn create_solid_brush_colorref(&mut self, colorref: u32) -> Result<u32, GdiError> {
        let style = BrushStyle::Solid(xrgb_colorref(colorref & RGB_MASK));
        self.push_brush(Brush { style, pattern: None, log: LogBrush { style: logical::BS_SOLID, color: colorref, hatch: 0 }, deleted: false })
    }

    /// A hatch style past the last drawn one still names a brush inside the
    /// interface range: it becomes a solid brush of the requested colour.
    /// Anything beyond that range names no brush at all. # C: O(1)
    pub fn create_hatch_brush(&mut self, style: u32, color: u32) -> Result<u32, GdiError> {
        self.create_hatch_brush_colorref(style, xrgb_colorref(color))
    }

    /// Keep hatch foregrounds logical until brush realization. # C: O(1)
    pub fn create_hatch_brush_colorref(&mut self, style: u32, color: u32) -> Result<u32, GdiError> {
        if style > HS_DIAGCROSS {
            if style >= HS_API_MAX { return Err(GdiError::InvalidDimensions); }
            return self.create_solid_brush_colorref(color);
        }
        self.push_brush(Brush {
            style: BrushStyle::Hatch { style, color: super::colorref_xrgb(color) },
            pattern: None, log: LogBrush { style: BS_HATCHED, color, hatch: u64::from(style) }, deleted: false,
        })
    }

    /// The brush a device context paints with, defaulting to the stock white
    /// brush the reference selects into a new context. # C: O(DCs)
    pub fn selected_brush_handle(&self, dc: u32) -> Result<u32, GdiError> {
        let state = &self.dcs.iter().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.ensure_active()?;
        Ok(state.brush.unwrap_or(self.stock_object(WHITE_BRUSH).ok_or(GdiError::NoSuchObject)?.handle))
    }

    /// Allocate a typed brush identity. # C: O(1)
    pub fn create_brush(&mut self, style: BrushStyle) -> Result<u32, GdiError> {
        self.push_brush(Brush { style, pattern: None, log: LogBrush::of_style(style), deleted: false })
    }

    /// A pattern brush copies the bitmap bits at creation; the source bitmap
    /// may be deleted immediately afterwards and the pattern still paints.
    /// # C: O(bitmaps + pattern pixels)
    pub fn create_pattern_brush(&mut self, bitmap: u32) -> Result<u32, GdiError> {
        let pattern = self.bitmap_pattern(bitmap)?;
        self.push_pattern_brush(pattern, LogBrush { style: BS_PATTERN, color: 0, hatch: u64::from(bitmap) })
    }


    pub(super) fn push_pattern_brush(&mut self, pattern: BitmapPattern, log: LogBrush) -> Result<u32, GdiError> {
        self.push_brush(Brush { style: BrushStyle::Pattern, pattern: Some(pattern), log, deleted: false })
    }

    fn push_brush(&mut self, brush: Brush) -> Result<u32, GdiError> {
        self.brushes.try_reserve(1).map_err(|_| GdiError::HandleLimit)?;
        let handle = self.allocate(TYPE_BRUSH)?;
        self.brushes.push((handle, brush));
        Ok(handle)
    }

    /// Capture requested outputs from the same live brush. # C: O(brushes + requested bytes)
    pub fn brush_info(&self, handle: u32, info: bool, bits: bool) -> Result<super::BrushInfo, GdiError> {
        let pattern = self.brushes.iter().find(|(id, brush)| *id == handle && !brush.deleted)
            .and_then(|(_, brush)| brush.pattern.as_ref()).ok_or(GdiError::NoSuchObject)?;
        pattern.brush_info(info, bits)
    }

    /// Immutable pattern bits of a dynamic pattern brush. # C: O(brushes)
    pub fn brush_pattern(&self, handle: u32) -> Option<&BitmapPattern> {
        self.brushes.iter().find(|(id, _)| *id == handle).and_then(|(_, brush)| brush.pattern.as_ref())
    }

    /// Return immutable brush attributes; DC_BRUSH color resolves in its DC. # C: O(brushes)
    pub fn brush_style(&self, handle: u32, dc_color: u32) -> Result<BrushStyle, GdiError> {
        if let Some(description) = self.stock_description(handle) {
            return match description {
                StockDescription::Brush(brush) => Ok(match brush.style {
                    StockStyle::Null => BrushStyle::Hollow,
                    StockStyle::Solid => BrushStyle::Solid(if brush.dc_color { dc_color } else { brush.color }),
                }),
                _ => Err(GdiError::NoSuchObject),
            };
        }
        self.brushes.iter().find(|(id, _)| *id == handle).map(|(_, brush)| brush.style).ok_or(GdiError::NoSuchObject)
    }

    /// Select only a live brush, returning the actual previous stock/dynamic identity. # C: O(DCs + brushes)
    pub fn select_brush(&mut self, dc: u32, brush: u32) -> Result<u32, GdiError> {
        self.brush_style(brush, RGB_MASK)?;
        let default = self.stock_object(WHITE_BRUSH).ok_or(GdiError::NoSuchObject)?.handle;
        let state = &mut self.dcs.iter_mut().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.ensure_active()?;
        let previous = state.brush.unwrap_or(default);
        state.brush = Some(brush);
        self.collect_deleted_brushes();
        Ok(previous)
    }

    /// Selected objects survive deletion until their final DC releases them. # C: O(DCs + brushes)
    pub fn delete_brush(&mut self, handle: u32) -> Result<(), GdiError> {
        if self.is_system_brush(handle) { return Ok(()); }
        if let Some(description) = self.stock_description(handle) {
            return if matches!(description, StockDescription::Brush(_)) { Ok(()) } else { Err(GdiError::NoSuchObject) };
        }
        let brush = &mut self.brushes.iter_mut().find(|(id, _)| *id == handle).ok_or(GdiError::NoSuchObject)?.1;
        brush.deleted = true;
        self.collect_deleted_brushes();
        Ok(())
    }

    /// Parent DC deletion calls this after removing its selection. # C: O(brushes * DCs)
    pub fn collect_deleted_brushes(&mut self) {
        let Self { dcs, brushes, slots, .. } = self;
        brushes.retain(|(id, brush)| {
            let keep = !brush.deleted || dcs.iter().any(|(_, dc)| dc.brush == Some(*id));
            if !keep { slots.release(*id); }
            keep
        });
    }

    /// The DC_BRUSH colour this context resolves the stock brush with. # C: O(DCs)
    pub fn dc_brush_color(&self, dc: u32) -> Result<u32, GdiError> {
        let state = &self.dcs.iter().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.ensure_active()?;
        Ok(state.dc_brush_color)
    }

    /// DC_BRUSH color belongs to the DC, not to the immutable stock object. # C: O(DCs)
    pub fn set_dc_brush_color(&mut self, dc: u32, color: u32) -> Result<u32, GdiError> {
        self.set_dc_brush_colorref(dc, xrgb_colorref(color)).map(xrgb_colorref)
    }

    /// Keep the logical DC brush across palette changes. # C: O(DCs)
    pub fn set_dc_brush_colorref(&mut self, dc: u32, color: u32) -> Result<u32, GdiError> {
        let state = &mut self.dcs.iter_mut().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.ensure_active()?;
        Ok(core::mem::replace(&mut state.dc_brush_color, color))
    }

    /// Apply all source-independent ROP3 truth tables to clipped canonical pixels. # C: O(DCs + brushes + clipped pixels)
    pub fn pat_blt(&mut self, dc: u32, x: i32, y: i32, width: i32, height: i32, rop: u32) -> Result<(), GdiError> {
        self.pat_blt_color(dc, x, y, width, height, rop, None)
    }

    /// Bound DC_BRUSH reads use a fresh shared COLORREF snapshot, never a private color mirror.
    /// # C: O(DCs + brushes + clipped pixels)
    pub fn pat_blt_shared_colors(&mut self, dc: u32, x: i32, y: i32, width: i32, height: i32, rop: u32, colors: SharedDcColors) -> Result<(), GdiError> {
        self.pat_blt_color(dc, x, y, width, height, rop, Some(colors))
    }

    /// A client fill lands under its record's logical-to-device translation:
    /// a forwarded erase offsets the window origin by the child's position, so
    /// the parent's client-rect fill reaches the child's device pixels.
    /// # C: O(DCs + brushes + clipped pixels)
    pub fn pat_blt_translated(&mut self, dc: u32, x: i32, y: i32, width: i32, height: i32, rop: u32,
        colors: SharedDcColors, origin: (i64, i64)) -> Result<(), GdiError> {
        let shift = |value: i32, by: i64| i64::from(value).checked_add(by).and_then(|value| i32::try_from(value).ok())
            .ok_or(GdiError::InvalidDimensions);
        self.pat_blt_color(dc, shift(x, origin.0)?, shift(y, origin.1)?, width, height, rop, Some(colors))
    }

    /// A selected solid brush follows the palette on each draw.
    /// # C: O(brushes + DCs + palettes)
    pub(super) fn solid_color(&self, dc: u32, handle: u32, dc_brush: u32, background: u32) -> Result<super::DcColor, GdiError> {
        let colorref = match self.stock_description(handle) {
            Some(StockDescription::Brush(stock)) if stock.dc_color => dc_brush,
            _ => self.log_brush(handle)?.color,
        };
        Ok(self.foreground_colorref(dc, colorref, background))
    }

    /// Realize one brush for one destination. A monochrome destination maps
    /// solid and hatch colours through the foreground rule and the hatch gaps
    /// through the background rule; a monochrome device-dependent pattern
    /// copies its bits unchanged into a monochrome bitmap with no colour table
    /// and takes the destination's text and background colours everywhere else.
    /// A colour pattern on any one-bit destination, and a solid colour other
    /// than black or white on a table-less one, are dithered (`brush/dither.rs`).
    /// # C: O(DCs + bitmaps + pattern pixels)
    pub(super) fn realize_brush(&self, dc: u32, handle: u32, style: BrushStyle, colors: SharedDcColors) -> Result<pattern::Fill, GdiError> {
        let style = match style {
            BrushStyle::Solid(_) => match self.solid_color(dc, handle, colors.brush, colors.background)? {
                super::DcColor::Rgb(rgb) => BrushStyle::Solid(rgb),
                pixel @ super::DcColor::Pixel(raw) => return Ok(pattern::Fill::Stored {
                    raw, color: self.dc_resolved_xrgb(dc, pixel),
                }),
            },
            BrushStyle::Hatch { style, .. } => BrushStyle::Hatch { style, color: self.dc_rgb(dc, self.log_brush(handle)?.color) },
            other => other,
        };
        self.realize_fill(dc, style, self.brush_pattern(handle), colors)
    }

    /// Both brush objects and geometric pens use the same destination rules.
    /// # C: O(DCs + bitmaps + pattern pixels)
    pub(super) fn realize_fill(&self, dc: u32, style: BrushStyle, source: Option<&BitmapPattern>,
        mut colors: SharedDcColors) -> Result<pattern::Fill, GdiError> {
        (colors.text, colors.background) = (self.dc_rgb(dc, colors.text), self.dc_rgb(dc, colors.background));
        let mono = self.dc_mono_table(dc);
        if let (BrushStyle::Solid(color), true) = (style, self.dc_is_table_less_mono(dc)) {
            if dither::solid_needs_dither(color) {
                return Ok(pattern::Fill::Tiled { stored: false, width: dither::SOLID_EXTENT, height: dither::SOLID_EXTENT,
                    cells: dither::solid_cells(color)?, origin: colors.brush_origin });
            }
        }
        let style = match style {
            BrushStyle::Solid(color) => BrushStyle::Solid(self.dc_foreground(dc, color, colors.background)),
            BrushStyle::Hatch { style, color } => {
                let foreground = self.dc_foreground(dc, color, colors.background);
                colors.background = self.dc_background(dc, color, colors.background);
                BrushStyle::Hatch { style, color: foreground }
            }
            other => other,
        };
        if style == BrushStyle::Pattern && self.dc_is_table_less_mono(dc) {
            if let Some(table) = self.dc_mono_table(dc) { (colors.text, colors.background) = (table[0].xrgb(), table[1].xrgb()); }
        }
        let realized = source.map(|p| self.palette_pattern(dc, p)).transpose()?;
        let destination = realized.as_ref().and_then(|_| self.dc_bitmap(dc)).and_then(|id| self.bitmap(id).ok());
        let mut fill = pattern::fill_for(style, realized.as_deref(), colors, destination)?;
        // A colour pattern reaches a one-bit destination dithered.
        if let (Some(table), Some(pattern), pattern::Fill::Tiled { width, cells, .. }) = (mono, realized.as_deref(), &mut fill) {
            if !pattern.takes_dc_colors() {
                for (index, cell) in cells.iter_mut().enumerate() {
                    let (x, y) = ((index % *width as usize) as i32, (index / *width as usize) as i32);
                    *cell = dither::pattern_cell(&table, *cell, x, y);
                }
            }
        }
        Ok(fill)
    }

    fn pat_blt_color(&mut self, dc: u32, x: i32, y: i32, width: i32, height: i32, rop: u32, shared: Option<SharedDcColors>) -> Result<(), GdiError> {
        let table = (rop >> 16) as u8;
        if super::blt::rop_uses_source(rop) { return Err(GdiError::InvalidDimensions); }
        let state = &self.dcs.iter().find(|(id, _)| *id == dc).ok_or(GdiError::NoSuchObject)?.1;
        state.ensure_active()?;
        let colors = shared.unwrap_or(SharedDcColors { brush: state.dc_brush_color, text: state.text.foreground,
            background: state.text.background, background_mode: state.text.background_mode, brush_origin: (0, 0) });
        let handle = state.brush.unwrap_or(self.stock_object(WHITE_BRUSH).ok_or(GdiError::NoSuchObject)?.handle);
        let style = self.brush_style(handle, colors.brush)?;
        let uses_brush = table & PATTERN_MASK != (table >> 4) & PATTERN_MASK;
        self.add_clipped_bounds(dc, super::blt::span_rect(super::BltCoords { x, y, width, height }))?;
        if style == BrushStyle::Hollow && uses_brush { return Ok(()); }
        let fill = self.realize_brush(dc, handle, style, colors)?;
        let mut target = self.raster_dc(dc)?;
        let clip = target.bounds();
        let (left, right) = super::blt::signed_span(x, width, clip.left, clip.right);
        let (top, bottom) = super::blt::signed_span(y, height, clip.top, clip.bottom);
        for row in top..bottom { for col in left..right {
            let Some(cell) = fill.pixel(&target, col, row) else { continue; };
            target.update_stored(col, row, |old| super::blt::rop3(table, cell, 0, old));
        } }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/brush.rs"]
mod tests;
