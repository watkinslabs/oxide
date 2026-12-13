//! Region predicates and RGNDATA serialization over canonical band coverage; 31fk§6.
use super::{bands, Vec, WindowRect, GdiError, Rect};
use crate::win32_window::PaintRegion;

pub const RDH_RECTANGLES: u32 = 1;
pub const RGNDATAHEADER_BYTES: usize = 32;
const RECT_BYTES: usize = 16;

/// Half-open coverage test: right and bottom edges are outside the region. # C: O(N_rects)
pub fn pt_in_region(region: &PaintRegion, x: i32, y: i32) -> bool {
    region.rects().iter().any(|r| r.right > x && r.left <= x && r.bottom > y && r.top <= y)
}

/// Any overlap with the ordered rectangle, not containment. # C: O(N_rects)
pub fn rect_in_region(region: &PaintRegion, rect: Rect) -> bool {
    let (left, right) = if rect.left > rect.right { (rect.right, rect.left) } else { (rect.left, rect.right) };
    let (top, bottom) = if rect.top > rect.bottom { (rect.bottom, rect.top) } else { (rect.top, rect.bottom) };
    region.rects().iter().any(|r| r.left < right && r.right > left && r.top < bottom && r.bottom > top)
}

/// Identity compares canonical bands, so equal coverage compares equal. # C: O(N_rects² log N_rects)
pub fn equal_region(first: &PaintRegion, second: &PaintRegion) -> Result<bool, GdiError> {
    Ok(bands::canonical(first)? == bands::canonical(second)?)
}

/// Translation of every rectangle; an out-of-range shift fails without mutating. # C: O(N_rects)
pub fn offset_region(region: &PaintRegion, x: i32, y: i32) -> Result<PaintRegion, GdiError> {
    region.translated(x, y).map_err(|_| GdiError::HandleLimit)
}

/// Reflect one region about the vertical axis of a space `width` wide: each
/// rectangle's x span becomes `[width - right, width - left]`. # C: O(N_rects²)
pub fn mirror_region(region: &PaintRegion, width: i32) -> Result<PaintRegion, GdiError> {
    let mut rects: Vec<WindowRect> = Vec::new();
    rects.try_reserve_exact(region.rects().len()).map_err(|_| GdiError::HandleLimit)?;
    for rect in region.rects() {
        rects.push(WindowRect { left: width.saturating_sub(rect.right), top: rect.top,
            right: width.saturating_sub(rect.left), bottom: rect.bottom });
    }
    PaintRegion::from_rects(&rects).map_err(|_| GdiError::HandleLimit)
}

/// Frame coverage is the source minus its four-way inward intersection. # C: O(N_rects² * fragments)
pub fn frame_region(region: &PaintRegion, x: i32, y: i32) -> Result<PaintRegion, GdiError> {
    if region.is_empty() { return Err(GdiError::NoSuchObject); }
    let mut inner = offset_region(region, x.wrapping_neg(), 0)?;
    for shift in [(x, 0), (0, y.wrapping_neg()), (0, y)] {
        let other = offset_region(region, shift.0, shift.1)?;
        intersect_into(&mut inner, &other)?;
    }
    let mut frame = region.try_copy().map_err(|_| GdiError::HandleLimit)?;
    frame.subtract(&inner).map_err(|_| GdiError::HandleLimit)?;
    Ok(frame)
}

/// Exact intersection expressed as a double subtraction of the outside coverage. # C: O(N_rects² * fragments)
pub fn intersect_into(left: &mut PaintRegion, right: &PaintRegion) -> Result<(), GdiError> {
    let mut outside = left.try_copy().map_err(|_| GdiError::HandleLimit)?;
    outside.subtract(right).map_err(|_| GdiError::HandleLimit)?;
    left.subtract(&outside).map_err(|_| GdiError::HandleLimit)
}

/// Byte size of the RGNDATA a region serializes into, header included. # C: O(N_rects² log N_rects)
pub fn region_data_size(bands: &[WindowRect]) -> usize { RGNDATAHEADER_BYTES + bands.len() * RECT_BYTES }

/// Serialize canonical bands as an RDH_RECTANGLES RGNDATA image. # C: O(N_bands)
pub fn region_data_bytes(region: &PaintRegion) -> Result<Vec<u8>, GdiError> {
    let bands = bands::canonical(region)?;
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve(region_data_size(&bands)).map_err(|_| GdiError::HandleLimit)?;
    let bound = bands::extents(&bands).unwrap_or(WindowRect { left: 0, top: 0, right: 0, bottom: 0 });
    let size = (bands.len() * RECT_BYTES) as u32;
    for word in [RGNDATAHEADER_BYTES as u32, RDH_RECTANGLES, bands.len() as u32, size] { out.extend_from_slice(&word.to_le_bytes()); }
    for value in [bound.left, bound.top, bound.right, bound.bottom] { out.extend_from_slice(&value.to_le_bytes()); }
    for rect in &bands {
        for value in [rect.left, rect.top, rect.right, rect.bottom] { out.extend_from_slice(&value.to_le_bytes()); }
    }
    Ok(out)
}

/// Rebuild a region from the rectangle array of an RGNDATA image. # C: O(N_rects²)
pub fn region_from_data(bytes: &[u8]) -> Result<PaintRegion, GdiError> {
    region_from_data_mapped(bytes, None)
}

/// Transform each source rectangle independently before union. Four corners
/// preserve skew and rotation that a bounding box would discard.
/// # C: O(rectangles + scan conversion + region unions)
pub fn region_from_data_mapped(bytes: &[u8], transform: Option<crate::win32_gdi::Xform>) -> Result<PaintRegion, GdiError> {
    region_from_reader(Some(bytes.len()), transform, |offset, target| {
        target.copy_from_slice(&bytes[offset..offset + target.len()]);
        Ok(())
    })
}

/// Read the header once and consume only its declared array, in bounded
/// batches. Wine supplies no byte count when playing an EMF clip. A supplied
/// length always bounds both reads, even when a transform is present.
/// # C: O(rectangles + scan conversion + region unions), O(1) input storage
pub fn region_from_reader(limit: Option<usize>, transform: Option<crate::win32_gdi::Xform>,
    mut read: impl FnMut(usize, &mut [u8]) -> Result<(), GdiError>) -> Result<PaintRegion, GdiError> {
    let limit = limit.unwrap_or(u32::MAX as usize);
    if limit < RGNDATAHEADER_BYTES { return Err(GdiError::InvalidDimensions); }
    let mut header = [0; RGNDATAHEADER_BYTES];
    read(0, &mut header)?;
    let size = u32::from_le_bytes(header[..4].try_into().unwrap());
    let count = u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize;
    if size < RGNDATAHEADER_BYTES as u32 || count > (limit - RGNDATAHEADER_BYTES) / RECT_BYTES {
        return Err(GdiError::InvalidDimensions);
    }
    let mut region = PaintRegion::default();
    let mut batch = [0; 32 * RECT_BYTES];
    let end = RGNDATAHEADER_BYTES + count * RECT_BYTES;
    let mut offset = RGNDATAHEADER_BYTES;
    while offset < end {
        let len = batch.len().min(end - offset);
        read(offset, &mut batch[..len])?;
        for input in batch[..len].chunks_exact(RECT_BYTES) {
            let value = |at: usize| i32::from_le_bytes(input[at..at + 4].try_into().unwrap());
            let rect = WindowRect { left: value(0), top: value(4), right: value(8), bottom: value(12) };
            if rect.left >= rect.right || rect.top >= rect.bottom { continue; }
            let part = rectangle_region(rect, transform)?;
            if region.is_empty() { region = part; }
            else { region.union(&part).map_err(|_| GdiError::HandleLimit)?; }
        }
        offset += len;
    }
    Ok(region)
}

fn rectangle_region(rect: WindowRect, transform: Option<crate::win32_gdi::Xform>) -> Result<PaintRegion, GdiError> {
    let Some(transform) = transform else {
        return PaintRegion::from_rect(rect).map_err(|_| GdiError::HandleLimit);
    };
    let point = |x, y| {
        let mapped = transform.apply(crate::win32_gdi::Point { x, y });
        super::scan::Point { x: mapped.x, y: mapped.y }
    };
    let a = point(rect.left, rect.top);
    let b = point(rect.right, rect.bottom);
    // Axis-aligned scaling, reflection and quarter turns need no scanlines.
    if (transform.m12 == 0.0 && transform.m21 == 0.0) || (transform.m11 == 0.0 && transform.m22 == 0.0) {
        return PaintRegion::from_rect(WindowRect { left: a.x.min(b.x), top: a.y.min(b.y),
            right: a.x.max(b.x), bottom: a.y.max(b.y) }).map_err(|_| GdiError::HandleLimit);
    }
    let corners = [a, point(rect.right, rect.top), b, point(rect.left, rect.bottom)];
    super::scan::poly_polygon_region(&corners, &[4], super::scan::WINDING)
}

#[cfg(test)]
#[path = "../tests/region_query.rs"]
mod tests;
