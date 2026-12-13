//! Blits, single pixels and gradients through the canonical raster owner.
use alloc::vec::Vec;
use ipc::win32_gdi::{RasterMap, BlendFunction, BltCoords, CLR_INVALID, GradientMode, TriVertex};
use super::super::{Operation, Rect};

/// A gradient vertex is six fields: two device coordinates then four
/// sixteen-bit colour channels padded to a whole word each.
const TRIVERTEX_BYTES: usize = 16;
/// One shape index is a whole word.
const INDEX_BYTES: usize = 4;
/// Shapes one request may name, bounding the kernel buffers it needs.
const MAX_SHAPES: u32 = 4096;
/// A parallelogram is named by three corner points of two words each.
const POINT_BYTES: usize = 8;
const PLG_POINTS: usize = 3;

/// Planes and depth this raster device reports; every surface is direct colour.
pub(super) fn device() -> (u32, u32) { (1, ipc::win32_gdi::SURFACE_BITS_PER_PIXEL) }

fn coords(rect: Rect) -> BltCoords { BltCoords { x: rect.x, y: rect.y, width: rect.width, height: rect.height } }

pub(super) fn dispatch(operation: Operation) -> u64 {
    match operation {
        Operation::BitBlt { dst, dst_rect, code, .. } | Operation::StretchBlt { dst, dst_rect, code, .. }
            if !ipc::win32_gdi::rop_uses_source(code) => {
            let Ok(handle) = u32::try_from(dst) else { return 0; };
            let Ok(target) = crate::nt_gdi::raster_dc(dst) else { return 0; };
            let Some(rect) = target.map.rect(coords(dst_rect),code) else { return 0; };
            u64::from(crate::nt_gdi::with_gdi(|state| state.pat_blt_shared_colors(handle,rect.x,rect.y,
                rect.width,rect.height,code & !ipc::win32_gdi::NOMIRRORBITMAP,target.colors)).is_ok())
        }
        Operation::BitBlt { dst, dst_rect, src, src_x, src_y, code } => {
            let source = BltCoords { x: src_x, y: src_y, width: dst_rect.width, height: dst_rect.height };
            let Some(p) = pair(dst, coords(dst_rect), src, source, code) else { return 0; };
            u64::from(crate::nt_gdi::with_gdi(|state| state.stretch_blt(p.dst, p.dst_rect, p.src, p.src_rect,
                code, p.colors, p.source_background, p.mode)).is_ok())
        }
        Operation::StretchBlt { dst, dst_rect, src, src_rect, code } => {
            let Some(p) = pair(dst, coords(dst_rect), src, coords(src_rect), code) else { return 0; };
            u64::from(crate::nt_gdi::with_gdi(|state| state.stretch_blt(p.dst, p.dst_rect, p.src, p.src_rect,
                code, p.colors, p.source_background, p.mode)).is_ok())
        }
        Operation::MaskBlt { dst, dst_rect, src, src_x, src_y, mask, mask_x, mask_y, code } => {
            let source = BltCoords { x: src_x, y: src_y, width: dst_rect.width, height: dst_rect.height };
            let Some(p) = pair(dst, coords(dst_rect), src, source, 0) else { return 0; };
            let mask = if mask == 0 { None } else { Some(u32::try_from(mask).ok()).flatten() };
            u64::from(crate::nt_gdi::with_gdi(|state| state.mask_blt_rects(p.dst, p.dst_rect, p.src, p.src_rect,
                mask, mask_x, mask_y, code, p.colors,
                p.source_background)).is_ok())
        }
        Operation::PlgBlt { dst, points, src, src_x, src_y, width, height, mask, mask_x, mask_y } => {
            if u32::try_from(dst).ok().and_then(ipc::win32_gdi::DcKind::of_handle)
                == Some(ipc::win32_gdi::DcKind::EnhMetafile) { return 1; }
            let whole = BltCoords { x: 0, y: 0, width, height };
            let Some(p) = pair(dst, whole, src, BltCoords { x: src_x, y: src_y, width, height }, 0) else { return 0; };
            let Some(points) = read_points(points) else { return 0; };
            // The corners are logical points of the destination.
            let mut device = [(0, 0); PLG_POINTS];
            for (slot, (x, y)) in device.iter_mut().zip(points) {
                let Some(point) = p.dst_map.point(x, y) else { return 0; };
                *slot = point;
            }
            let mask = if mask == 0 { None } else { Some(u32::try_from(mask).ok()).flatten() };
            u64::from(crate::nt_gdi::with_gdi(|state| state.plg_blt(p.dst, device, p.src, p.src_rect.x, p.src_rect.y,
                p.src_rect.width, p.src_rect.height, mask, mask_x, mask_y, p.colors, p.source_background)).is_ok())
        }
        Operation::TransparentBlt { dst, dst_rect, src, src_rect, transparent } => {
            let Some(p) = pair(dst, coords(dst_rect), src, coords(src_rect), 0) else { return 0; };
            u64::from(crate::nt_gdi::with_gdi(|state| state.transparent_blt(p.dst, p.dst_rect, p.src,
                p.src_rect, colorref_xrgb(transparent))).is_ok())
        }
        Operation::AlphaBlend { dst, dst_rect, src, src_rect, blend } => {
            let Some(p) = pair(dst, coords(dst_rect), src, coords(src_rect), 0) else { return 0; };
            if src_rect.width < 0 || src_rect.height < 0 || dst_rect.width < 0 || dst_rect.height < 0 {
                return invalid_parameter();
            }
            let blend = BlendFunction::from_dword(blend);
            let result = crate::nt_gdi::with_gdi(|state| match state.alpha_blend_device(p.dst, p.dst_rect, p.src, p.src_rect, blend) {
                Err(ipc::win32_gdi::GdiError::InvalidDimensions) => Ok(false),
                result => result.map(|_| true),
            });
            match result { Ok(true) => 1, Ok(false) => invalid_parameter(), Err(_) => 0 }
        }
        Operation::GradientFill { dc, vertices, vertex_count, indexes, shape_count, mode } =>
            gradient(dc, vertices, vertex_count, indexes, shape_count, mode),
        Operation::GetPixel { dc, x, y } => {
            let Some((handle, x, y, _)) = device_point(dc, x, y) else { return u64::from(CLR_INVALID); };
            match crate::nt_gdi::with_gdi(|state| state.get_pixel(handle, x, y)) {
                Ok(color) => u64::from(xrgb_colorref(color)), Err(_) => u64::from(CLR_INVALID),
            }
        }
        Operation::SetPixel { dc, x, y, color } => {
            use ipc::win32_gdi::{EmfPrimitive, Point};
            if crate::nt_gdi::dc_state::record_emf(dc, EmfPrimitive::Pixel(Point { x, y })).is_some() {
                return u64::from(CLR_INVALID);
            }
            let Some((handle, x, y, rop)) = device_point(dc, x, y) else { return u64::from(CLR_INVALID); };
            match crate::nt_gdi::with_gdi(|state| state.set_pixel_rop(handle, x, y, color, rop)) {
                Ok(stored) => u64::from(xrgb_colorref(stored)), Err(_) => u64::from(CLR_INVALID),
            }
        }
        Operation::ExtFloodFill { dc, x, y, color, kind } => {
            let Ok(handle) = u32::try_from(dc) else { return 0; };
            let Ok(raster) = crate::nt_gdi::raster_dc(dc) else { return 0; };
            let Some((x, y)) = raster.map.point(x, y) else { return 0; };
            u64::from(crate::nt_gdi::with_gdi(|state| state.ext_flood_fill(handle, x, y, color, kind, raster.colors)).is_ok())
        }
        _ => 0,
    }
}

/// COLORREF and the canonical surface word are byte-reversed views of the same
/// three channels. # C: O(1)
fn colorref_xrgb(color: u32) -> u32 { ((color & 0xff) << 16) | (color & 0xff00) | ((color >> 16) & 0xff) }
fn xrgb_colorref(color: u32) -> u32 { if color == CLR_INVALID { color } else { colorref_xrgb(color) } }

/// Both contexts of one blit with their rectangles already on the device, the
/// destination's colours and stretch mode, and the source's background colour
/// a monochrome destination keys on.
struct Pair { dst: u32, src: u32, dst_rect: BltCoords, src_rect: BltCoords, dst_map: RasterMap,
    colors: ipc::win32_gdi::SharedDcColors, mode: u32, source_background: u32 }

/// Map each rectangle through its own DC. # C: O(processes + DCs)
fn pair(dst: u64, dst_rect: BltCoords, src: u64, src_rect: BltCoords, code: u32) -> Option<Pair> {
    let (dst_handle, src_handle) = (u32::try_from(dst).ok()?, u32::try_from(src).ok()?);
    let target = crate::nt_gdi::raster_dc(dst).ok()?;
    let source = if src == dst { target } else { crate::nt_gdi::raster_dc(src).ok()? };
    Some(Pair { dst: dst_handle, src: src_handle, dst_rect: target.map.rect(dst_rect, code)?,
        src_rect: source.map.rect(src_rect, code)?, dst_map: target.map, colors: target.colors, mode: target.mode,
        source_background: source.colors.background })
}

/// One logical point of a context on its device. # C: O(processes + DCs)
fn device_point(dc: u64, x: i32, y: i32) -> Option<(u32, i32, i32, u16)> {
    let handle = u32::try_from(dc).ok()?;
    let raster = crate::nt_gdi::raster_dc(dc).ok()?;
    let (x, y) = raster.map.point(x, y)?;
    Some((handle, x, y, raster.rop))
}

fn read_points(address: u64) -> Option<[(i32, i32); PLG_POINTS]> {
    let mut bytes = [0u8; POINT_BYTES * PLG_POINTS];
    uaccess::copy_from_user(&mut bytes, address).ok()?;
    let word = |at: usize| i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    Some([(word(0), word(4)), (word(8), word(12)), (word(16), word(20))])
}

fn invalid_parameter() -> u64 {
    const ERROR_INVALID_PARAMETER: u64 = 87;
    crate::nt_rtl::set_last_win32_error(ERROR_INVALID_PARAMETER);
    0
}

fn gradient(dc: u64, vertices: u64, vertex_count: u32, indexes: u64, shape_count: u32, mode: GradientMode) -> u64 {
    let Ok(dc) = u32::try_from(dc) else { return 0; };
    if vertices == 0 || indexes == 0 || vertex_count == 0 || shape_count == 0
        || mode > ipc::win32_gdi::GRADIENT_FILL_TRIANGLE { return invalid_parameter(); }
    if vertex_count > MAX_SHAPES || shape_count > MAX_SHAPES { return 0; }
    let Some(mut vertices) = read_vertices(vertices, vertex_count) else { return 0; };
    // Vertices are logical points of the context.
    let Ok(raster) = crate::nt_gdi::raster_dc(u64::from(dc)) else { return 0; };
    for vertex in vertices.iter_mut() {
        let Some((x, y)) = raster.map.point(vertex.x, vertex.y) else { return 0; };
        vertex.x = x; vertex.y = y;
    }
    let stride = if mode == ipc::win32_gdi::GRADIENT_FILL_TRIANGLE { 3 } else { 2 };
    let Some(count) = shape_count.checked_mul(stride) else { return 0; };
    let Some(indexes) = read_indexes(indexes, count) else { return 0; };
    u64::from(crate::nt_gdi::with_gdi(|state| state.gradient_fill(dc, &vertices, &indexes, mode)).is_ok())
}

fn read_vertices(address: u64, count: u32) -> Option<Vec<TriVertex>> {
    let mut bytes = Vec::new();
    let len = (count as usize).checked_mul(TRIVERTEX_BYTES)?;
    bytes.try_reserve(len).ok()?;
    bytes.resize(len, 0);
    uaccess::copy_from_user(&mut bytes, address).ok()?;
    let mut out = Vec::new();
    out.try_reserve_exact(count as usize).ok()?;
    for chunk in bytes.chunks_exact(TRIVERTEX_BYTES) {
        let word = |at: usize| i32::from_le_bytes([chunk[at], chunk[at + 1], chunk[at + 2], chunk[at + 3]]);
        let short = |at: usize| u16::from_le_bytes([chunk[at], chunk[at + 1]]);
        out.push(TriVertex { x: word(0), y: word(4), red: short(8), green: short(10), blue: short(12), alpha: short(14) });
    }
    Some(out)
}

fn read_indexes(address: u64, count: u32) -> Option<Vec<u32>> {
    let mut bytes = Vec::new();
    let len = (count as usize).checked_mul(INDEX_BYTES)?;
    bytes.try_reserve(len).ok()?;
    bytes.resize(len, 0);
    uaccess::copy_from_user(&mut bytes, address).ok()?;
    let mut out = Vec::new();
    out.try_reserve_exact(count as usize).ok()?;
    for chunk in bytes.chunks_exact(INDEX_BYTES) { out.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])); }
    Some(out)
}
