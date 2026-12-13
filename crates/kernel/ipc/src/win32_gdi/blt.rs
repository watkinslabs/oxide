//! Source-dependent raster operations between device contexts; 31fk§4.
//! Module manifest: `rop.rs` owns the ternary raster truth table and the
//! stretch sampling; `pixel.rs` owns single-pixel read, write and flood fill;
//! `blend.rs` owns per-pixel alpha, transparency and gradient inputs;
//! `gradient.rs` owns gradient coverage, channel stepping and dithering;
//! `indexed.rs` owns bulk palette conversion;
//! `mask.rs` owns the masked and parallelogram copies built on them;
//! `mono.rs` owns monochrome/colour conversion of a copied source.
use super::{GdiError, GdiManager, Rect, SharedDcColors};
#[path = "blt/rop.rs"]
mod rop;
#[path = "blt/pixel.rs"]
mod pixel;
#[path = "blt/blend.rs"]
mod blend;
#[path = "blt/gradient.rs"]
mod gradient;
#[path = "blt/indexed.rs"]
mod indexed;
pub(super) use indexed::SourcePixels;
pub(super) use indexed::PaletteLookup;
#[path = "blt/mask.rs"]
mod mask;
#[path = "blt/mono.rs"]
mod mono;
pub(super) use mono::CopyWindow;
pub use rop::{rop2, rop3, rop_uses_source, signed_span, StretchMode, BLACKONWHITE, WHITEONBLACK, COLORONCOLOR, HALFTONE};
pub use blend::{BlendFunction, TriVertex, GradientMode, AC_SRC_OVER, AC_SRC_ALPHA,
    GRADIENT_FILL_RECT_H, GRADIENT_FILL_RECT_V, GRADIENT_FILL_TRIANGLE};
pub use pixel::{FLOODFILLBORDER, FLOODFILLSURFACE};

/// The reference names raster operations by their whole thirty-two bit code;
/// the ternary truth table is its third byte.
pub const SRCCOPY: u32 = 0x00cc_0020;
pub const SRCAND: u32 = 0x0088_00c6;
pub const SRCPAINT: u32 = 0x00ee_0086;
pub const SRCINVERT: u32 = 0x0066_0046;
/// Pattern-only fill from the destination's selected brush.
pub const PATCOPY: u32 = 0x00f0_0021;
/// A bit that asks the operation not to mirror a mirrored layout.
pub const NOMIRRORBITMAP: u32 = 0x8000_0000;
const RGB_MASK: u32 = 0x00ff_ffff;

/// One source rectangle sampled for a destination rectangle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BltCoords { pub x: i32, pub y: i32, pub width: i32, pub height: i32 }

/// Device geometry for a raster operation, derived from the same client
/// page as its colours and the DC owner's world transform.
#[derive(Clone, Copy)]
pub struct RasterMap { transform: super::Xform, translation: Option<(i64, i64)>, layout: u32 }

impl RasterMap {
    /// # C: O(1)
    pub fn new(mut attr: super::DcAttr, page: Option<super::PageAttr>) -> Option<Self> {
        if let Some(page) = page { attr.page = page; }
        let page = attr.page;
        if [page.wnd_ext.cx, page.wnd_ext.cy, page.vport_ext.cx, page.vport_ext.cy].contains(&0) { return None; }
        // Preserve integer precision and checked addition for MM_TEXT.
        let translation = (page.is_translation() && attr.world_to_wnd == super::Xform::IDENTITY).then(|| (
            i64::from(page.vport_org.x) - i64::from(page.wnd_org.x),
            i64::from(page.vport_org.y) - i64::from(page.wnd_org.y)));
        let transform = super::Xform::combine(&attr.world_to_wnd, &attr.window_to_viewport());
        Some(Self { transform, translation, layout: page.layout })
    }

    /// # C: O(1)
    pub fn point(self, x: i32, y: i32) -> Option<(i32, i32)> {
        if let Some(origin) = self.translation { return translate_point(x, y, origin); }
        let p = self.transform.apply(super::Point { x, y });
        Some((p.x, p.y))
    }

    /// Round both corners before subtracting so adjacent blits meet, even
    /// with a fractional scale or a negative viewport extent. # C: O(1)
    pub fn rect(self, rect: BltCoords, code: u32) -> Option<BltCoords> {
        const PRESERVE_BITMAP: u32 = 8;
        let (mut x, y) = self.point(rect.x, rect.y)?;
        let (mut right, bottom) = self.point(rect.x.checked_add(rect.width)?, rect.y.checked_add(rect.height)?)?;
        if self.layout & super::LAYOUT_RTL != 0 && (self.layout & PRESERVE_BITMAP != 0 || code & NOMIRRORBITMAP != 0) {
            core::mem::swap(&mut x, &mut right);
        }
        Some(BltCoords { x, y, width: right.checked_sub(x)?, height: bottom.checked_sub(y)? })
    }

    /// Device transfers map only the destination point. In RTL layout
    /// the mapped x names the last pixel of the unscaled row. # C: O(1)
    pub fn device_origin(self, x: i32, y: i32, width: i32) -> Option<(i32, i32)> {
        let (x, y) = self.point(x, y)?;
        let x = if self.layout & super::LAYOUT_RTL != 0 { x.checked_sub(width.checked_sub(1)?)? } else { x };
        Some((x, y))
    }
}

impl BltCoords {
    /// Logical coordinates moved onto the device by a context's MM_TEXT
    /// translation; extents are unchanged. A position the translation carries
    /// out of range refuses. # C: O(1)
    pub fn translated(self, origin: (i64, i64)) -> Option<BltCoords> {
        let (x, y) = translate_point(self.x, self.y, origin)?;
        Some(BltCoords { x, y, ..self })
    }
}

/// One logical point under a context's MM_TEXT translation. # C: O(1)
pub fn translate_point(x: i32, y: i32, origin: (i64, i64)) -> Option<(i32, i32)> {
    let shift = |value: i32, by: i64| i64::from(value).checked_add(by).and_then(|value| i32::try_from(value).ok());
    Some((shift(x, origin.0)?, shift(y, origin.1)?))
}

impl GdiManager {
    /// Copy with a full ternary raster operation. A code that does not read
    /// its source is the pattern-only operation instead. Source pixels are
    /// snapshotted before any destination write, so a context blitted onto
    /// itself reads its own pre-operation state. `colors` are the
    /// destination's; `source_background` is the source context's background
    /// colour, which a monochrome destination keys on.
    /// # C: O(DCs + source pixels + clipped pixels)
    pub fn stretch_blt(&mut self, dst: u32, dst_rect: BltCoords, src: u32, src_rect: BltCoords,
        code: u32, colors: SharedDcColors, source_background: u32, mode: StretchMode) -> Result<(), GdiError> {
        let code = code & !NOMIRRORBITMAP;
        if !rop_uses_source(code) {
            return self.pat_blt_shared_colors(dst, dst_rect.x, dst_rect.y, dst_rect.width, dst_rect.height, code, colors);
        }
        if dst_rect.width == 0 || dst_rect.height == 0 || src_rect.width == 0 || src_rect.height == 0 {
            return Err(GdiError::InvalidDimensions);
        }
        // StretchBlt omits the last positive source column or row when
        // the mapped destination is exactly one device pixel on that axis.
        let mut src_rect = src_rect;
        if dst_rect.width == 1 && src_rect.width > 1 { src_rect.width -= 1; }
        if dst_rect.height == 1 && src_rect.height > 1 { src_rect.height -= 1; }
        if mode != HALFTONE || (dst_rect.width == src_rect.width && dst_rect.height == src_rect.height) {
            if let Some(copy) = self.mono_copy(src, dst, src_rect, colors, source_background)? {
                return self.blt_values(dst, dst_rect, copy.rect, &copy.words, copy.width, copy.height,
                    code, colors, mode, SourcePixels::Stored, None);
            }
        }
        // A halftone stretch averages colour channels, which stored values do not carry.
        if let Some((width, height, source)) = (mode != HALFTONE).then(|| self.blt_stored_source(src, dst)).flatten() {
            return self.blt_values(dst, dst_rect, src_rect, &source, width, height, code, colors, mode, SourcePixels::Stored, None);
        }
        let (source_width, source_height, source) = self.blt_source_raster(src, dst, colors, source_background)
            .ok_or(GdiError::NoSuchObject)?;
        let origin = match self.dc_bitmap(src) {
            Some(id) => SourcePixels::from_depth(self.bitmap(id)?.bpp),
            None => SourcePixels::Direct,
        };
        self.blt_values(dst, dst_rect, src_rect, &source, source_width, source_height, code, colors, mode, origin, None)
    }

    /// Combine one immutable XRGB raster with the destination through a
    /// ternary raster operation. Context-to-context copies and caller-supplied
    /// device-independent images both land here, so the sampling, clipping and
    /// truth-table application have one owner.
    /// # C: O(DCs + clipped pixels)
    pub fn blt_raster(&mut self, dst: u32, dst_rect: BltCoords, src_rect: BltCoords, source: &[u32],
        source_width: i32, source_height: i32, code: u32, colors: SharedDcColors, mode: StretchMode) -> Result<(), GdiError> {
        self.blt_values(dst, dst_rect, src_rect, source, source_width, source_height, code, colors, mode, SourcePixels::Direct, None)
    }

    /// The truth-table owner: `source` holds XRGB colours, or the
    /// destination's own stored values when `stored`; `written` clips the
    /// copy to the source pixels an image supplies. Pattern and source are
    /// combined with the destination as stored values. # C: O(DCs + clipped pixels)
    pub(super) fn blt_values(&mut self, dst: u32, dst_rect: BltCoords, src_rect: BltCoords, source: &[u32],
        source_width: i32, source_height: i32, code: u32, colors: SharedDcColors, mode: StretchMode, origin: SourcePixels,
        written: Option<&[bool]>) -> Result<(), GdiError> {
        if dst_rect.width == 0 || dst_rect.height == 0 || src_rect.width == 0 || src_rect.height == 0 {
            return Err(GdiError::InvalidDimensions);
        }
        let table = (code >> 16) as u8;
        let fill = self.realized_brush_fill(dst, colors)?;
        let sample = rop::Sampler { pixels: source, width: source_width, height: source_height, mode, written };
        self.add_clipped_bounds(dst, span_rect(dst_rect))?;
        let mut target = self.raster_dc(dst)?;
        let clip = target.bounds();
        let (left, right) = rop::signed_span(dst_rect.x, dst_rect.width, clip.left, clip.right);
        let (top, bottom) = rop::signed_span(dst_rect.y, dst_rect.height, clip.top, clip.bottom);
        let sampling = BltCoords {
            x: rop::mirrored_origin(dst_rect.x, dst_rect.width, src_rect.x, src_rect.width, source_width),
            y: rop::mirrored_origin(dst_rect.y, dst_rect.height, src_rect.y, src_rect.height, source_height),
            ..dst_rect
        };
        let (left,right) = if sampling.x == dst_rect.x { (left,right) }
            else { rop::signed_span(sampling.x, sampling.width, left, right) };
        let (top,bottom) = if sampling.y == dst_rect.y { (top,bottom) }
            else { rop::signed_span(sampling.y, sampling.height, top, bottom) };
        let mut lookup = PaletteLookup::new(origin == SourcePixels::Direct && target.index_depth() == Some(8),
            left, top, right, bottom);
        for y in top..bottom { for x in left..right {
            let Some(source_pixel) = sample.at(sampling, src_rect, x, y) else { continue; };
            let Some(pattern) = fill.pixel(&target, x, y) else { continue; };
            let source_pixel = if origin == SourcePixels::Stored { source_pixel }
                else { lookup.encode(&target, source_pixel) };
            target.update_stored(x, y, |old| rop3(table, pattern, source_pixel, old));
        } }
        Ok(())
    }

    /// Equal source and destination extents; the reference routes it through
    /// the stretching operation unchanged. # C: O(DCs + copied pixels)
    pub fn bit_blt(&mut self, dst: u32, x: i32, y: i32, width: i32, height: i32, src: u32, src_x: i32, src_y: i32,
        code: u32, colors: SharedDcColors, source_background: u32) -> Result<(), GdiError> {
        self.stretch_blt(dst, BltCoords { x, y, width, height }, src,
            BltCoords { x: src_x, y: src_y, width, height }, code, colors, source_background, COLORONCOLOR)
    }

    /// Mirrored extents are refused before anything is read. The transparent
    /// colour is compared against the stretched source, and matching pixels
    /// leave the destination untouched. # C: O(DCs + destination pixels)
    pub fn transparent_blt(&mut self, dst: u32, dst_rect: BltCoords, src: u32, src_rect: BltCoords,
        transparent: u32) -> Result<(), GdiError> {
        if dst_rect.width < 0 || dst_rect.height < 0 || src_rect.width < 0 || src_rect.height < 0 {
            return Err(GdiError::InvalidDimensions);
        }
        if dst_rect.width == 0 || dst_rect.height == 0 || src_rect.width == 0 || src_rect.height == 0 { return Ok(()); }
        let (source_width, source_height, source) = self.dc_pixel_snapshot(src).ok_or(GdiError::NoSuchObject)?;
        let sample = rop::Sampler { pixels: &source, width: source_width, height: source_height, mode: COLORONCOLOR, written: None };
        self.add_clipped_bounds(dst, span_rect(dst_rect))?;
        let mut target = self.raster_dc(dst)?;
        let clip = target.bounds();
        let (left, right) = rop::signed_span(dst_rect.x, dst_rect.width, clip.left, clip.right);
        let (top, bottom) = rop::signed_span(dst_rect.y, dst_rect.height, clip.top, clip.bottom);
        for y in top..bottom { for x in left..right {
            // The colour key and the copy ignore any alpha byte the source stores.
            let Some(pixel) = sample.at(dst_rect, src_rect, x, y).map(|pixel| pixel & RGB_MASK) else { continue; };
            if pixel == transparent & RGB_MASK { continue; }
            target.update(x, y, |_| pixel);
        } }
        Ok(())
    }

    /// Per-pixel alpha over a stretched source. Negative extents, a source
    /// larger than its context and an overlapping self-blit are all refused
    /// before any pixel moves. # C: O(DCs + requested source and destination pixels)
    pub fn alpha_blend(&mut self, dst: u32, dst_rect: BltCoords, src: u32, src_rect: BltCoords,
        blend: BlendFunction) -> Result<(), GdiError> {
        if dst_rect.width < 0 || dst_rect.height < 0 { return Err(GdiError::InvalidDimensions); }
        self.alpha_blend_device(dst, dst_rect, src, src_rect, blend)
    }

    /// Mapped destination axes may reverse under the viewport transform.
    /// The ingress checks logical extents before passing device coordinates.
    /// # C: O(DCs + requested source and destination pixels)
    pub fn alpha_blend_device(&mut self, dst: u32, dst_rect: BltCoords, src: u32, src_rect: BltCoords,
        blend: BlendFunction) -> Result<(), GdiError> {
        if src_rect.x < 0 || src_rect.y < 0 || src_rect.width < 0 || src_rect.height < 0 {
            return Err(GdiError::InvalidDimensions);
        }
        let validate = |width: i32, height: i32, argb: bool| {
            if src_rect.width > width - src_rect.x || src_rect.height > height - src_rect.y {
                return Err(GdiError::InvalidDimensions);
            }
            if src == dst && src_rect.x + src_rect.width > dst_rect.x
                && src_rect.x < dst_rect.x.saturating_add(dst_rect.width)
                && src_rect.y + src_rect.height > dst_rect.y
                && src_rect.y < dst_rect.y.saturating_add(dst_rect.height) {
                return Err(GdiError::InvalidDimensions);
            }
            if dst_rect.width == 0 || dst_rect.height == 0 || src_rect.width == 0 || src_rect.height == 0 {
                return Ok(false);
            }
            if blend.alpha_format & AC_SRC_ALPHA != 0 && !argb { return Err(GdiError::InvalidDimensions); }
            Ok(true)
        };
        let (copy, argb_source) = if let Some(handle) = self.dc_bitmap(src) {
            let bitmap = self.bitmap(handle)?;
            let argb = bitmap.stores_alpha();
            if !validate(bitmap.width, bitmap.height, argb)? { return Ok(()); }
            (CopyWindow::capture(src_rect, bitmap.width, bitmap.height, |x,y| bitmap.pixel(x,y).unwrap_or(0))?, argb)
        } else {
            let (width, height, pixels) = self.dc_backing_surface(src).ok_or(GdiError::NoSuchObject)?;
            if !validate(width, height, true)? { return Ok(()); }
            (CopyWindow::capture(src_rect, width, height, |x,y| pixels[y as usize * width as usize + x as usize])?, true)
        };
        let src_rect = copy.rect;
        let sample = rop::Sampler { pixels: &copy.words, width: copy.width, height: copy.height, mode: COLORONCOLOR, written: None };
        self.add_clipped_bounds(dst, span_rect(dst_rect))?;
        let mut target = self.raster_dc(dst)?;
        let clip = target.bounds();
        let (left, right) = rop::signed_span(dst_rect.x, dst_rect.width, clip.left, clip.right);
        let (top, bottom) = rop::signed_span(dst_rect.y, dst_rect.height, clip.top, clip.bottom);
        let mut lookup = PaletteLookup::new(matches!(target.index_depth(), Some(4 | 8)), left, top, right, bottom);
        for y in top..bottom { for x in left..right {
            let Some(pixel) = sample.at(dst_rect, src_rect, x, y) else { continue; };
            target.map_stored(x, y, |surface, old| {
                let mixed = blend.apply(pixel, surface.value_color(old), argb_source);
                lookup.encode(surface, mixed)
            });
        } }
        Ok(())
    }

    /// Interpolate colour across every named rectangle or triangle. Every
    /// index must name a supplied vertex, and the mode must be one the
    /// reference names. # C: O(DCs + covered pixels)
    pub fn gradient_fill(&mut self, dc: u32, vertices: &[TriVertex], indexes: &[u32], mode: GradientMode) -> Result<(), GdiError> {
        let shapes = gradient::gradient_shapes(vertices, indexes, mode).ok_or(GdiError::InvalidDimensions)?;
        let mut covered = super::empty_bounds();
        for shape in &shapes { super::add_bounds_rect(&mut covered, &shape.bounds()); }
        self.add_clipped_bounds(dc, covered)?;
        let format = gradient::Format::for_bitmap(self.dc_bitmap(dc).map(|id| self.bitmap(id)).transpose()?);
        let mut target = self.raster_dc(dc)?;
        let clip = target.bounds();
        let mut result = Ok(());
        for shape in &shapes {
            let drawn = shape.draw(clip, format, |x, y, color| {
                let raw = target.pixel_value(color);
                target.update_raw(x, y, raw);
            });
            if !drawn && target.intersects_clip(shape.bounds()) { result = Err(GdiError::InvalidDimensions); }
        }
        result
    }

    /// Whether a context's storage reads back as an A8R8G8B8 image: a selected
    /// bitmap decides by its own format, and every device surface is one.
    /// # C: O(DCs + bitmaps)
    pub fn dc_source_is_argb(&self, dc: u32) -> Option<bool> {
        match self.dc_bitmap(dc) {
            Some(handle) => self.bitmap(handle).ok().map(super::Bitmap::stores_alpha),
            None => self.dcs.iter().any(|(id, _)| *id == dc).then_some(true),
        }
    }

    /// Realize the destination's selected brush once per operation. # C: O(brushes + pattern pixels)
    fn realized_brush_fill(&self, dc: u32, colors: SharedDcColors) -> Result<super::brush::Fill, GdiError> {
        let handle = self.selected_brush_handle(dc)?;
        let style = self.brush_style(handle, colors.brush)?;
        self.realize_brush(dc, handle, style, colors)
    }
}

/// Device rectangle a possibly mirrored destination extent covers. # C: O(1)
pub(super) fn span_rect(coords: BltCoords) -> Rect {
    let (left, right) = rop::signed_span(coords.x, coords.width, i32::MIN, i32::MAX);
    let (top, bottom) = rop::signed_span(coords.y, coords.height, i32::MIN, i32::MAX);
    Rect { left, top, right, bottom }
}

/// Bounding rectangle helpers shared by the gradient shapes. # C: O(1)
pub(super) fn bounding(points: &[(i32, i32)]) -> Rect {
    let mut rect = Rect { left: i32::MAX, top: i32::MAX, right: i32::MIN, bottom: i32::MIN };
    for (x, y) in points {
        rect.left = rect.left.min(*x); rect.top = rect.top.min(*y);
        rect.right = rect.right.max(*x); rect.bottom = rect.bottom.max(*y);
    }
    rect
}

#[cfg(test)]
#[path = "tests/blt.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/blt_icon.rs"]
mod icon_tests;

#[cfg(test)]
#[path = "tests/blt_imagelist.rs"]
mod imagelist_tests;

#[cfg(test)]
#[path = "tests/blt_bounds.rs"]
mod bounds_tests;
