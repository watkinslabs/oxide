//! GetGlyphOutline: glyph metrics, the two bitmap families and the two
//! polygon families, from the same realization the renderer draws with.
use super::{outline_data, put, put16};
use syscall::nt_native_gdi as abi;
use windows_gdi::{GlyphRaster, RasterFont};

const GGO_METRICS: u32 = 0;
const GGO_BITMAP: u32 = 1;
const GGO_NATIVE: u32 = 2;
const GGO_BEZIER: u32 = 3;
const GGO_GRAY2_BITMAP: u32 = 4;
const GGO_GRAY4_BITMAP: u32 = 5;
const GGO_GRAY8_BITMAP: u32 = 6;
const GGO_GLYPH_INDEX: u32 = 0x80;
const GGO_UNHINTED: u32 = 0x100;
/// Monochrome rows are DWORD aligned, measured in bits.
const MONO_ALIGNMENT: usize = 32;
const GRAY_ALIGNMENT: usize = 4;
/// The identity transform, as the eight words of a 2-by-2 fixed-point matrix.
const IDENTITY: [u16; 8] = [0, 1, 0, 0, 0, 0, 0, 1];

fn max_level(format: u32) -> u32 {
    match format { GGO_GRAY2_BITMAP => 4, GGO_GRAY4_BITMAP => 16, GGO_GRAY8_BITMAP => 64, _ => 255 }
}

/// Glyph metrics in the Windows record order. GDI clips the black box to the
/// realized cell's ascent/descent even when the source outline exceeds it.
/// # C: O(1)
fn vertical_tsb(font: &RasterFont, bytes: &[u8], glyph: u16) -> Option<i32> {
    let vhea = super::super::native::font_height::table(bytes, b"vhea")?;
    let vmtx = super::super::native::font_height::table(bytes, b"vmtx")?;
    let long = usize::from(super::super::native::font_height::word(vhea, 34)?);
    let glyph = usize::from(glyph);
    let offset = if glyph < long { glyph.checked_mul(4)?.checked_add(2)? } else {
        long.checked_mul(4)?.checked_add(glyph.checked_sub(long)?.checked_mul(2)?)?
    };
    let tsb = i32::from(super::super::native::font_height::word(vmtx, offset)? as i16);
    Some(font.scale_design_units(tsb, false))
}

fn vertical_descent(font: &RasterFont, bytes: &[u8], fallback: i32) -> i32 {
    super::super::native::font_height::table(bytes, b"OS/2")
        .and_then(|os2| super::super::native::font_height::word(os2, 70))
        .map(|value| font.scale_design_units(i32::from(value as i16), false))
        .unwrap_or(-fallback)
}

pub(super) fn vertical_abc(font: &RasterFont, bytes: &[u8], glyph: u16) -> Option<[i32; 3]> {
    let raster = font.glyph_raster(glyph).ok()?;
    let a = vertical_tsb(font, bytes, glyph).unwrap_or(raster.bottom + raster.height as i32);
    let b = raster.width as i32;
    Some([a, b.max(1), raster.advance - a - b.max(1)])
}

fn metrics(font: &RasterFont, bytes: &[u8], raster: &windows_gdi::GlyphRaster, vertical: bool, glyph: u16) -> Vec<u8> {
    let text_metrics = font.text_metrics_w().ok();
    let ascent = text_metrics.as_ref().map(|bytes| i32::from_le_bytes(bytes[4..8].try_into().unwrap())).unwrap_or(i32::MAX);
    let descent = text_metrics.as_ref().map(|bytes| i32::from_le_bytes(bytes[8..12].try_into().unwrap())).unwrap_or(i32::MAX);
    let top = (raster.bottom + raster.height as i32).min(ascent);
    let bottom = raster.bottom.max(-descent);
    let mut out = vec![0u8; abi::GLYPH_METRICS_BYTES as usize];
    let (width, height, left, top) = if vertical {
        let abc = font.glyph_abc(glyph).ok();
        (raster.width.max(1), raster.height.max(1), vertical_tsb(font, bytes, glyph).unwrap_or(top),
            abc.map(|values| values[0] + values[1] + vertical_descent(font, bytes, descent)).unwrap_or(raster.left + raster.width as i32 - descent))
    } else { (raster.width.max(1), (top - bottom).max(1) as usize, raster.left, top) };
    put(&mut out, 0, width as i32);
    put(&mut out, 4, height as i32);
    put(&mut out, 8, left);
    put(&mut out, 12, top);
    put16(&mut out, 16, raster.advance as i16 as u16);
    out
}

fn mono(raster: &windows_gdi::GlyphRaster) -> (usize, Vec<u8>) {
    let pitch = (raster.width + MONO_ALIGNMENT - 1) / MONO_ALIGNMENT * (MONO_ALIGNMENT / 8);
    let mut bits = vec![0u8; pitch * raster.height];
    for row in 0..raster.height {
        for column in 0..raster.width {
            if raster.coverage[row * raster.width + column] >= abi::MONO_THRESHOLD {
                bits[row * pitch + column / 8] |= 0x80 >> (column % 8);
            }
        }
    }
    (pitch * raster.height, bits)
}

fn gray(raster: &windows_gdi::GlyphRaster, format: u32) -> (usize, Vec<u8>) {
    let pitch = (raster.width + GRAY_ALIGNMENT - 1) / GRAY_ALIGNMENT * GRAY_ALIGNMENT;
    let level = max_level(format);
    let mut bytes = vec![0u8; pitch * raster.height];
    for row in 0..raster.height {
        for column in 0..raster.width {
            let coverage = raster.coverage[row * raster.width + column];
            bytes[row * pitch + column] = abi::gray_level(coverage, level as u8);
        }
    }
    (pitch * raster.height, bytes)
}

/// Answer one glyph-outline request; the caller's transform must be the
/// identity because this realization rasterizes no transformed outline.
/// # C: O(glyph pixels or glyph points)
pub(super) fn execute(font: &RasterFont, bytes: &[u8], request: &abi::QueryRequest, input: &[u16], vertical: bool) -> Option<(u32, Vec<u8>)> {
    if input.len() != abi::MAT2_WORDS as usize { return None; }
    let identity = input == IDENTITY;
    let format = request.flags & !GGO_UNHINTED;
    let glyph_index = format & GGO_GLYPH_INDEX != 0;
    let glyph = if glyph_index { u16::try_from(request.first).ok()? }
        else { font.glyph_for(request.first) };
    let format = format & !GGO_GLYPH_INDEX;
    // A caller-supplied glyph index is an index into this face, not an
    // arbitrary value that can fall through to the .notdef metric fallback.
    if glyph_index && glyph >= font.glyph_count() { return None; }
    let raster = match font.glyph_raster(glyph) {
        Ok(raster) => raster,
        Err(_) if format == GGO_METRICS => {
            let (left, advance) = font.glyph_abc(glyph).map(|abc| (abc[0], abc.into_iter().sum()))
                .unwrap_or_else(|_| (0, char::from_u32(request.first)
                    .map(|character| i32::from(font.scaled_advance(character, 1)))
                    .unwrap_or(0)));
            GlyphRaster { left, bottom: 0, width: 1, height: 1,
                advance, coverage: vec![0] }
        }
        Err(_) => return None,
    };
    let mut data = if request.aux == 0 { Vec::new() } else { metrics(font, bytes, &raster, vertical, glyph) };
    if format == GGO_METRICS { return Some((1, data)); }
    if !identity { return None; }
    let (needed, produced) = match format {
        GGO_BITMAP => mono(&raster),
        GGO_GRAY2_BITMAP | GGO_GRAY4_BITMAP | GGO_GRAY8_BITMAP => gray(&raster, format),
        GGO_NATIVE | GGO_BEZIER => {
            let outline = outline_data::outline(bytes, glyph, font.design_units_per_em(), font.pixel_size())?;
            let polygons = if format == GGO_NATIVE { outline_data::native(&outline) } else { outline_data::bezier(&outline) };
            (polygons.len(), polygons)
        }
        _ => return None,
    };
    let needed = u32::try_from(needed).ok()?;
    if request.output == 0 || request.capacity == 0 { return Some((needed, data)); }
    // An empty glyph and a buffer that cannot hold the form are both refusals.
    if needed == 0 || needed > request.capacity { return None; }
    data.extend_from_slice(&produced);
    Some((needed, data))
}
