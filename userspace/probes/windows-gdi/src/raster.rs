use fontdue::{Font as TrueTypeFont, FontSettings};
use std::sync::{Arc, OnceLock};
use crate::{Gdi, GdiError, Rect};
use crate::fnt::BitmapFace;
use crate::sfnt::{self, Sfnt};
#[path = "raster_measure.rs"]
mod measure;
#[path = "raster_glyph.rs"]
mod glyph;
#[path = "raster_query.rs"]
mod query;
#[path = "raster_positioned.rs"]
mod positioned;
#[path = "raster_bitmap.rs"]
mod bitmap;
#[path = "raster_dispatch.rs"]
mod dispatch;
pub use measure::FontMeasurement;
pub use query::GlyphRaster;
pub use bitmap::{BitmapRealization, BitmapScale, CodePage};

const MAX_TEXT_PIXELS: usize = 16 * 1024 * 1024;
pub const ETO_OPAQUE: u32 = 0x0002;
pub const ETO_CLIPPED: u32 = 0x0004;
/// `TEXTMETRICW` byte offsets the realized identity owns.
const TM_UNDERLINED: usize = 53;
const TM_STRUCK_OUT: usize = 54;
const TM_PITCH_AND_FAMILY: usize = 55;
const TM_CHARSET: usize = 56;
/// `tmUnderlined`/`tmStruckOut` of a face realized with the attribute.
const TM_ATTRIBUTE_SET: u8 = 0xff;

#[derive(Debug, Eq, PartialEq)]
pub enum RasterError { InvalidFont, InvalidSize, TooLarge }

#[derive(Debug)]
pub enum TextOutputError { Raster(RasterError), Gdi(GdiError) }

/// One realized face: an outline face at an em size, or a bitmap face at an
/// integer scale, with the identity the selection gave it.
pub struct RasterFont { kind: Kind, identity: Identity, metrics: OnceLock<[u8; 60]> }

/// A parsed outline face, shared by every realization of it at any size:
/// a face's outlines and metric tables are parsed once, not once per size.
#[derive(Clone)]
pub struct OutlineFace { font: Arc<TrueTypeFont>, sfnt: Option<Arc<Sfnt>> }

impl OutlineFace {
    /// Parse face `index` of an outline file (0 for a single-face file). # C: O(font_size)
    pub fn parse(bytes: &[u8], index: u32) -> Result<Self, RasterError> {
        let settings = FontSettings { collection_index: index, ..FontSettings::default() };
        let font = TrueTypeFont::from_bytes(bytes, settings).map_err(|_| RasterError::InvalidFont)?;
        Ok(Self { font: Arc::new(font), sfnt: Sfnt::parse(bytes, index).map(Arc::new) })
    }
}

/// Styles a realization synthesizes because its face lacks them.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Simulations { pub bold: bool, pub italic: bool }

enum Kind { Outline(Outline), Bitmap(BitmapRealization) }

/// The realization fields a selection decides rather than the face file:
/// the charset chosen for the request, the face's pitch and family byte,
/// and the logical underline and strike-out attributes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Identity { pub charset: u8, pub pitch_and_family: u8, pub underline: bool, pub strike_out: bool }

/// An outline realization: `size` is the em size in pixels, `sized` the
/// size selection it came from (absent for a bare em size), `width` the
/// logical average width it was asked for (0 for the natural width).
struct Outline { font: Arc<TrueTypeFont>, sfnt: Option<Arc<Sfnt>>, size: f32, sized: Option<sfnt::Size>,
    width_scale: f32, width: i32, simulations: Simulations, vertical: bool }

pub struct RasterSurface<T = u32> { pub width: u32, pub height: u32, pub pixels: Vec<T> }

impl RasterFont {
    /// Load a TrueType/OpenType font from caller-owned bytes. # C: O(font_size)
    pub fn from_bytes(bytes: &[u8], size: f32) -> Result<Self, RasterError> {
        Self::from_collection(bytes, 0, size)
    }

    /// Load face `index` of a TrueType collection, or the face of a single
    /// font file at index 0. # C: O(font_size)
    pub fn from_collection(bytes: &[u8], index: u32, size: f32) -> Result<Self, RasterError> {
        if !size.is_finite() || size <= 0.0 { return Err(RasterError::InvalidSize); }
        Self::from_outline(&OutlineFace::parse(bytes, index)?, size)
    }

    /// An already parsed outline face realized at an em size. # C: O(1)
    pub fn from_outline(face: &OutlineFace, size: f32) -> Result<Self, RasterError> {
        if !size.is_finite() || size <= 0.0 { return Err(RasterError::InvalidSize); }
        Ok(Self::outline(face, size, None))
    }

    /// An outline face realized for a logical cell (positive) or em
    /// (negative) height, 0 for the default; `None` for a face without the
    /// metric tables the selection reads. # C: O(VDMX records)
    pub fn from_outline_height(face: &OutlineFace, height: i32) -> Result<Self, RasterError> {
        let sized = face.sfnt.as_ref().ok_or(RasterError::InvalidFont)?.size_for_height(height);
        if sized.ppem <= 0 { return Err(RasterError::InvalidSize); }
        Ok(Self::outline(face, sized.ppem as f32, Some(sized)))
    }

    fn outline(face: &OutlineFace, size: f32, sized: Option<sfnt::Size>) -> Self {
        let outline = Outline { font: Arc::clone(&face.font), sfnt: face.sfnt.clone(), size, sized, width_scale: 1.0, width: 0,
            simulations: Simulations::default(), vertical: false };
        Self { kind: Kind::Outline(outline), identity: Identity::default(), metrics: OnceLock::new() }
    }

    /// Synthesize the styles the face lacks. # C: O(1)
    pub fn with_simulations(mut self, simulations: Simulations) -> Self {
        if let Kind::Outline(outline) = &mut self.kind { outline.simulations = simulations; }
        self.metrics = OnceLock::new();
        self
    }

    pub fn with_vertical(mut self, vertical: bool) -> Self {
        if let Kind::Outline(outline) = &mut self.kind { outline.vertical = vertical; }
        self
    }

    /// A bitmap face realized at its integer scale. # C: O(1)
    pub fn from_bitmap(face: Arc<BitmapFace>, scale: BitmapScale, codepage: Arc<CodePage>) -> Self {
        let identity = Identity { charset: face.header.charset, pitch_and_family: face.header.pitch_and_family, ..Identity::default() };
        Self { kind: Kind::Bitmap(BitmapRealization::new(face, scale, codepage)), identity, metrics: OnceLock::new() }
    }

    /// Apply logical average width to glyph geometry and natural advances, not caller lpDx.
    pub fn with_logical_width(self, width: i32) -> Result<Self, RasterError> {
        let width = width.checked_abs().ok_or(RasterError::InvalidSize)?;
        if width > syscall::nt_native_gdi::MAX_WIDTH { return Err(RasterError::InvalidSize); }
        let Self { kind, identity, .. } = self;
        let kind = match kind { Kind::Outline(outline) => Kind::Outline(outline.with_logical_width(width)?), bitmap => bitmap };
        Ok(Self { kind, identity, metrics: OnceLock::new() })
    }

    /// Give the realization the identity its selection decided. # C: O(1)
    pub fn with_identity(mut self, identity: Identity) -> Self { self.identity = identity; self.metrics = OnceLock::new(); self }

    /// The identity this realization reports. # C: O(1)
    pub fn identity(&self) -> Identity { self.identity }

    /// Whether this realization is a scalable outline face. # C: O(1)
    pub fn scalable(&self) -> bool { matches!(self.kind, Kind::Outline(_)) }

    /// Serialize the complete TEXTMETRICW record of this realization,
    /// computed once. # C: O(1) first, O(1) after
    pub fn text_metrics_w(&self) -> Result<[u8; 60], RasterError> {
        if let Some(bytes) = self.metrics.get() { return Ok(*bytes); }
        let bytes = self.compute_text_metrics()?;
        let _ = self.metrics.set(bytes);
        Ok(bytes)
    }

    fn compute_text_metrics(&self) -> Result<[u8; 60], RasterError> {
        let mut bytes = match &self.kind { Kind::Outline(o) => o.text_metrics_w()?, Kind::Bitmap(b) => b.text_metrics_w() };
        let set = |on: bool| if on { TM_ATTRIBUTE_SET } else { 0 };
        bytes[TM_UNDERLINED] = set(self.identity.underline);
        bytes[TM_STRUCK_OUT] = set(self.identity.strike_out);
        bytes[TM_PITCH_AND_FAMILY] = self.identity.pitch_and_family;
        bytes[TM_CHARSET] = self.identity.charset;
        Ok(bytes)
    }

    /// Rasterize UTF-16 text into an opaque XRGB tile using native font metrics. # C: O(N_text + pixels)
    pub fn rasterize(&self, text: &[u16], foreground: u32, background: u32) -> Result<RasterSurface, RasterError> {
        self.rasterize_with_advances(text, None, foreground, background)
    }

    /// Rasterize text with optional per-code-unit advances supplied by `lpDx`. # C: O(N_text + pixels)
    pub fn rasterize_with_advances(&self, text: &[u16], advances: Option<&[i32]>, foreground: u32, background: u32) -> Result<RasterSurface, RasterError> {
        self.rasterize_background(text, advances, foreground, Some(background))
    }

    /// Preserve glyph coverage as non-premultiplied ARGB for destination blending. # C: O(N_text + pixels)
    pub fn rasterize_alpha(&self, text: &[u16], advances: Option<&[i32]>, foreground: u32) -> Result<RasterSurface, RasterError> {
        self.rasterize_background(text, advances, foreground, None)
    }

    fn rasterize_background(&self, text: &[u16], advances: Option<&[i32]>, foreground: u32, background: Option<u32>) -> Result<RasterSurface, RasterError> {
        self.rasterize_positioned(text, advances, 0, foreground, background).map(|(_, _, raster)| raster)
    }

    /// Implement the userspace portion of `ExtTextOutW`, including opaque and clipped output. # C: O(N_text + pixels) plus kernel service
    pub fn ext_text_out(&self, gdi: &Gdi, dc: u64, x: i32, y: i32, flags: u32, rect: Option<Rect>, text: &[u16], advances: Option<&[i32]>, foreground: u32, background: u32) -> Result<(), TextOutputError> {
        if flags & (ETO_OPAQUE | ETO_CLIPPED) != 0 && rect.is_none() { return Err(TextOutputError::Raster(RasterError::InvalidSize)); }
        let (left, top, surface) = self.rasterize_positioned(text, advances, flags, foreground, Some(background)).map_err(TextOutputError::Raster)?;
        let x = x.checked_add(left).ok_or(TextOutputError::Raster(RasterError::TooLarge))?;
        let y = y.checked_add(top).ok_or(TextOutputError::Raster(RasterError::TooLarge))?;
        if flags & ETO_OPAQUE != 0 {
            let Some(rect) = rect else { return Err(TextOutputError::Raster(RasterError::InvalidSize)); };
            gdi.fill_rect(dc, rect, background).map_err(TextOutputError::Gdi)?;
        }
        if text.is_empty() { return Ok(()); }
        if flags & ETO_CLIPPED != 0 {
            let Some(rect) = rect else { return Err(TextOutputError::Raster(RasterError::InvalidSize)); };
            gdi.draw_raster_clipped(dc, x, y, &surface, rect).map_err(TextOutputError::Gdi)
        } else {
            gdi.draw_raster(dc, x, y, &surface).map_err(TextOutputError::Gdi)
        }
    }
}

impl Outline {
    /// Apply a logical average width to glyph geometry and natural
    /// advances: the ratio of the width to the face's own average width at
    /// this size. # C: O(1)
    fn with_logical_width(mut self, width: i32) -> Result<Self, RasterError> {
        self.width = width;
        if width == 0 { self.width_scale = 1.0; return Ok(self); }
        let average = self.average_width()?;
        if average <= 0 { return Err(RasterError::InvalidFont); }
        self.width_scale = (f64::from(width) / f64::from(average)) as f32;
        Ok(self)
    }
}

fn blend(foreground: u32, background: u32, alpha: u32) -> u32 {
    let channel = |shift: u32| ((foreground >> shift & 0xff) * alpha + (background >> shift & 0xff) * (255 - alpha) + 127) / 255;
    channel(16) << 16 | channel(8) << 8 | channel(0)
}

fn advance_for_utf16_span(advances: &[i32], start: usize, units: usize, stride: usize, axis: usize) -> Option<i64> {
    if axis >= stride || stride == 0 { return None; }
    let range = advances.get(start.checked_mul(stride)?..start.checked_add(units)?.checked_mul(stride)?)?;
    Some(range.iter().skip(axis).step_by(stride).map(|v| i64::from(*v)).sum())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_font_and_scale_without_ffi_or_host_dependencies() {
        assert!(matches!(RasterFont::from_bytes(&[], 12.0), Err(RasterError::InvalidFont)));
        assert!(matches!(RasterFont::from_bytes(&[], 0.0), Err(RasterError::InvalidSize)));
    }

    #[test]
    fn blends_xrgb_channels_without_alpha_in_surface_contract() {
        assert_eq!(blend(0x00ff_0000, 0x0000_0000, 128), 0x0080_0000);
        assert_eq!(blend(0x0012_3456, 0x00ab_cdef, 0), 0x00ab_cdef);
        assert_eq!(blend(0x0012_3456, 0x00ab_cdef, 255), 0x0012_3456);
    }

    #[test]
    fn ext_text_out_consumes_advances_per_utf16_code_unit() {
        let text = [0xd83d, 0xde00, b'X' as u16];
        let mut start = 0;
        let mut total = 0;
        for decoded in char::decode_utf16(text.iter().copied()) {
            let character = decoded.unwrap_or(char::REPLACEMENT_CHARACTER);
            let units = character.len_utf16();
            total += advance_for_utf16_span(&[10, 20, 30], start, units, 1, 0).unwrap();
            start += units;
        }
        assert_eq!(start, text.len());
        assert_eq!(total, 60);
    }

    #[test]
    fn ext_text_out_rejects_advances_shorter_than_utf16_count() {
        assert_eq!(advance_for_utf16_span(&[10], 0, 2, 1, 0), None);
        assert_eq!(advance_for_utf16_span(&[10, 20], 1, 2, 1, 0), None);
    }
}
