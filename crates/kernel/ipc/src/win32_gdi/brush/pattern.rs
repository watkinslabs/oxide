//! Pattern-brush realization: one immutable bitmap copy becomes tiled XRGB cells.
use alloc::vec::Vec;
use super::super::{GdiError, MAX_SURFACE_PIXELS};
use super::super::bitmap::BitmapPattern;
use super::BrushStyle;

/// The DC attributes a brush can consume: three colours, the background mode
/// and the brush origin, the device point a pattern's first cell sits on.
/// All three are COLORREFs resolved against the DC when drawing.
/// A bound client mirrors them in shared memory, so the caller supplies them
/// rather than the owner reading a private copy that the client may already
/// have replaced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedDcColors { pub brush: u32, pub text: u32, pub background: u32, pub background_mode: u32,
    pub brush_origin: (i32, i32) }

/// A hatch cell is eight pixels square.
const HATCH_EXTENT: i32 = 8;
/// Background mode that paints the gaps between hatch lines.
pub const OPAQUE: u32 = 2;
/// Hatch styles, in the order the caller names them.
pub const HS_HORIZONTAL: u32 = 0;
pub const HS_DIAGCROSS: u32 = 5;
/// A style past the last named one but inside the interface range becomes a
/// solid brush; anything beyond is refused.
pub const HS_API_MAX: u32 = 12;

/// The eight rows of one hatch cell, most significant bit leftmost. # C: O(1)
pub fn hatch_rows(style: u32) -> Option<[u8; 8]> {
    Some(match style {
        HS_HORIZONTAL => [0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0x00],
        1 => [0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08],
        2 => [0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01],
        3 => [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80],
        4 => [0x08, 0x08, 0x08, 0xff, 0x08, 0x08, 0x08, 0x08],
        HS_DIAGCROSS => [0x81, 0x42, 0x24, 0x18, 0x18, 0x24, 0x42, 0x81],
        _ => return None,
    })
}

/// Realized brush pixels. A pattern is expanded once per operation because a
/// monochrome device-dependent pattern resolves against the destination DC's
/// text and background colors, which change between operations.
pub enum Fill { Uniform(u32), Stored { raw: u32, color: u32 }, Tiled { stored: bool, width: i32, height: i32, cells: Vec<u32>, origin: (i32, i32) },
    /// Eight rows of eight one-bit cells: a set bit takes the brush colour, a
    /// clear one the background, or nothing at all when the destination's
    /// background mode is transparent.
    Hatch { rows: [u8; 8], color: u32, background: Option<u32>, origin: (i32, i32) } }

/// Pixels encoded for one destination. Reuse the tile allocation and pay
/// for palette lookup once per cell, independent of the area of the stroke.
pub(crate) struct StoredFill(Fill);

impl StoredFill {
    /// A pixel already in the destination format. # C: O(1)
    pub(crate) fn solid(raw: u32) -> Self { Self(Fill::Uniform(raw)) }
    /// Sample without another colour conversion. # C: O(1)
    pub(crate) fn at(&self, x: i32, y: i32) -> Option<u32> { self.0.color(x, y) }
}

impl Fill {
    /// Convert colours in place before rasterizing. # C: O(cells × palette)
    pub(crate) fn into_stored(mut self, target: &super::super::dc_lease::DcRaster<'_>) -> StoredFill {
        let encode = |value| target.pixel_value(value);
        match &mut self {
            Self::Stored { raw, .. } => return StoredFill::solid(*raw),
            Self::Uniform(value) => *value = encode(*value),
            Self::Hatch { color, background, .. } => {
                *color = encode(*color);
                *background = background.map(encode);
            }
            Self::Tiled { stored: true, .. } => {}
            Self::Tiled { cells, .. } => {
                for value in cells { *value = encode(*value); }
            }
        }
        StoredFill(self)
    }

    /// A DIB index must survive duplicate RGB entries in the table.
    /// # C: O(colour table)
    pub(crate) fn pixel(&self, target: &super::super::dc_lease::DcRaster<'_>, x: i32, y: i32) -> Option<u32> {
        match self {
            Self::Stored { raw, .. } => Some(*raw),
            Self::Tiled { stored: true, .. } => self.color(x, y),
            _ => self.color(x, y).map(|color| target.pixel_value(color)),
        }
    }

    /// A tile repeats on its own extent from the brush origin: device pixel
    /// `(x, y)` takes the cell at `(x - origin.x, y - origin.y)` modulo the
    /// extent. # C: O(1)
    pub fn color(&self, x: i32, y: i32) -> Option<u32> {
        let cell = |origin: (i32, i32), width: i32, height: i32| (
            (i64::from(x) - i64::from(origin.0)).rem_euclid(i64::from(width)) as usize,
            (i64::from(y) - i64::from(origin.1)).rem_euclid(i64::from(height)) as usize);
        match self {
            Self::Uniform(color) | Self::Stored { color, .. } => Some(*color),
            Self::Tiled { width, height, cells, origin, .. } => {
                let (column, row) = cell(*origin, *width, *height);
                Some(cells.get(row * (*width as usize) + column).copied().unwrap_or(0))
            }
            Self::Hatch { rows, color, background, origin } => {
                let (column, row) = cell(*origin, HATCH_EXTENT, HATCH_EXTENT);
                if rows[row] >> (7 - column) & 1 != 0 { Some(*color) } else { *background }
            }
        }
    }
}

/// Realize before any destination pixel is touched: an unresolvable pattern
/// depth fails the whole operation instead of painting part of it.
/// # C: O(pattern pixels)
#[cfg(test)]
pub fn fill(style: BrushStyle, pattern: Option<&BitmapPattern>, colors: SharedDcColors) -> Result<Fill, GdiError> {
    fill_for(style, pattern, colors, None)
}

/// Encode matching words and direct-to-indexed patterns once per cell.
/// # C: O(pattern pixels × palette)
pub(super) fn fill_for(style: BrushStyle, pattern: Option<&BitmapPattern>, colors: SharedDcColors,
    destination: Option<&super::super::Bitmap>) -> Result<Fill, GdiError> {
    match style {
        BrushStyle::Solid(color) => Ok(Fill::Uniform(color)),
        BrushStyle::Hollow => Ok(Fill::Uniform(0)),
        BrushStyle::Hatch { style, color } => Ok(Fill::Hatch { rows: hatch_rows(style).ok_or(GdiError::InvalidDimensions)?,
            color, background: (colors.background_mode == OPAQUE).then_some(colors.background), origin: colors.brush_origin }),
        BrushStyle::Pattern => {
            let pattern = pattern.ok_or(GdiError::NoSuchObject)?;
            let (width, height) = (pattern.width, pattern.height);
            let count = (width as usize).checked_mul(height as usize).ok_or(GdiError::InvalidDimensions)?;
            if width <= 0 || height <= 0 || count > MAX_SURFACE_PIXELS { return Err(GdiError::InvalidDimensions); }
            let mut cells = Vec::new();
            cells.try_reserve(count).map_err(|_| GdiError::HandleLimit)?;
            let matching = destination.is_some_and(|dst| pattern.matches_direct(dst));
            let palette = destination.filter(|dst| dst.bpp == 8 && pattern.bpp > 8);
            let mut lookup = super::super::blt::PaletteLookup::new(palette.is_some(), 0, 0, width, height);
            for y in 0..height { for x in 0..width {
                let value = if matching { pattern.stored_cell(x, y) }
                    else { pattern.pixel(x, y, colors.text, colors.background) }.ok_or(GdiError::InvalidDimensions)?;
                cells.push(match palette {
                    Some(dst) => lookup.map(value, |rgb| super::super::bitmap::pixels::nearest_index(dst.color_table(), rgb)),
                    None => value,
                });
            } }
            Ok(Fill::Tiled { stored: matching || palette.is_some(), width, height, cells, origin: colors.brush_origin })
        }
    }
}

#[cfg(test)]
#[path = "tests/pattern.rs"]
mod tests;
