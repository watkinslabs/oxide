//! Serialize native 64-bit outline metrics; strings contain relative byte offsets.
use super::native::font_height::{table, word};
use super::registry::face_name;
use super::select::{SIMULATED_BOLD, SIMULATED_ITALIC};
use windows_gdi::RasterFont;
const FIXED: usize = 232;
const OS2_X_HEIGHT: usize = 86;
const OS2_CAP_HEIGHT: usize = 88;
/// `fsSelection` italic and bold bits.
const FS_ITALIC: u16 = 0x0001;
const FS_BOLD: u16 = 0x0020;
fn put(bytes: &mut [u8], offset: usize, value: i32) { bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes()); }
fn name(bytes: &[u8], id: u16) -> Option<Vec<u8>> {
    let units = face_name(bytes, id)?;
    let mut out = Vec::with_capacity(units.len() * 2 + 2);
    for unit in units { out.extend_from_slice(&unit.to_le_bytes()); }
    out.extend_from_slice(&[0, 0]);
    Some(out)
}
/// `simulations`: the realization's synthesized styles (`SIMULATED_*`).
pub(super) fn metrics(font: &RasterFont, bytes: &[u8], simulations: u16) -> Option<Vec<u8>> {
    let head = table(bytes, b"head")?;
    let os2 = table(bytes, b"OS/2")?;
    let hhea = table(bytes, b"hhea")?;
    let post = table(bytes, b"post")?;
    let mut out = vec![0; FIXED];
    let tm = font.text_metrics_w().ok()?;
    out[4..64].copy_from_slice(&tm);
    out[65..75].copy_from_slice(os2.get(32..42)?);
    // fsSelection, with the bits of the styles this realization synthesizes.
    let mut selection = word(os2, 62)?;
    if simulations & SIMULATED_ITALIC != 0 { selection |= FS_ITALIC; }
    if simulations & SIMULATED_BOLD != 0 { selection |= FS_BOLD; }
    put(&mut out, 76, i32::from(selection));
    put(&mut out, 80, (word(os2, 8)? & 0x30e) as i32);
    put(&mut out, 84, word(hhea, 18)? as i16 as i32);
    put(&mut out, 88, word(hhea, 20)? as i16 as i32);
    // The ABI's italic angle and minimum PPEM fields are zero for this scalable realization.
    put(&mut out, 96, word(head, 18)? as i32);
    for (dest, source) in [(100, 68), (104, 70), (108, 72)] {
        put(&mut out, dest, font.scale_design_units(word(os2, source)? as i16 as i32, false));
    }
    // sCapHeight and sxHeight exist from OS/2 version 2; an older record reports zero for both.
    for (dest, source) in [(112, OS2_CAP_HEIGHT), (116, OS2_X_HEIGHT)] {
        put(&mut out, dest, font.scale_design_units(word(os2, source).unwrap_or(0) as i16 as i32, false));
    }
    for (dest, source, horizontal) in [(120, 36, true), (124, 42, false), (128, 40, true), (132, 38, false)] {
        put(&mut out, dest, font.scale_design_units(word(head, source)? as i16 as i32, horizontal));
    }
    put(&mut out, 136, i32::from_le_bytes(tm[4..8].try_into().ok()?));
    put(&mut out, 140, -i32::from_le_bytes(tm[8..12].try_into().ok()?));
    put(&mut out, 144, font.scale_design_units(word(hhea, 8)? as i16 as i32, false));
    for (dest, source, horizontal) in [(152, 10, true), (156, 12, false), (160, 14, true), (164, 16, false),
        (168, 18, true), (172, 20, false), (176, 22, true), (180, 24, false), (184, 26, false), (188, 28, false)] {
        put(&mut out, dest, font.scale_design_units(word(os2, source)? as i16 as i32, horizontal));
    }
    put(&mut out, 192, font.scale_design_units(word(post, 10)? as i16 as i32, false));
    put(&mut out, 196, font.scale_design_units(word(post, 8)? as i16 as i32, false));
    for (dest, id) in [(200, 1), (216, 2), (208, 4), (224, 3)] {
        let value = name(bytes, id)?;
        let offset = out.len() as u64;
        out[dest..dest + 8].copy_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&value);
    }
    let len = i32::try_from(out.len()).ok()?;
    put(&mut out, 0, len);
    Some(out)
}
