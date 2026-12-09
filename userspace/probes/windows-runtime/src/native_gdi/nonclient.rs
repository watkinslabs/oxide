//! Normalize a canonical profile using the same native font resource cache as text drawing.
use syscall::nt_native_gdi as abi;
fn integer(bytes: &[u8], offset: usize) -> Option<i32> { Some(i32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?)) }
fn put(bytes: &mut [u8], offset: usize, value: i32) { bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes()); }

/// Minimum window width: three caption buttons, the caption height, four
/// average caption characters, two sizing frames and four pixels of slack.
const SM_CXMIN: u32 = 28;
/// The 52 letters whose run width over 26, halved and rounded, is the
/// average character width; a face that cannot measure them counts 10.
const LETTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UNMEASURED_CHAR: i32 = 10;
/// Dialog frame width a sizing frame adds the border to.
const DLG_FRAME: i32 = 3;

pub(super) fn system_metric(input: &[u16], index: u32) -> Option<u32> {
    if !abi::system_metric_needs_font(index) { return None; }
    let bytes = normalize(input, abi::NONCLIENT_BYTES)?;
    if index == SM_CXMIN { return min_width(&bytes); }
    let (offset, extra) = match index { 4 => (20, 1), 15 => (220, 1), 31 => (20, 0),
        51 => (120, 1), 53 => (120, 0), 55 => (220, 0), 58 => (20, 6), _ => return None };
    let value = integer(&bytes, offset)?.checked_add(extra)?;
    if value <= 0 { return None; }
    Some(value as u32)
}

/// SM_CXMIN from the normalized profile and the caption face. # C: O(52) glyph advances
fn min_width(bytes: &[u8]) -> Option<u32> {
    let caption_width = integer(bytes, 16)?;
    let caption_height = integer(bytes, 20)?;
    let frame = DLG_FRAME.checked_add(integer(bytes, 4)?.max(1))?;
    let average = realize_profile_face(bytes, 24)
        .and_then(|realized| realized.font.measure_utf16(&LETTERS.encode_utf16().collect::<Vec<_>>(), i32::MAX).ok())
        .map(|run| (run.width / 26 + 1) / 2).filter(|width| *width != 0).unwrap_or(UNMEASURED_CHAR);
    let value = caption_width.checked_mul(3)?.checked_add(caption_height)?.checked_add(average.checked_mul(4)?)?
        .checked_add(frame.checked_mul(2)?)?.checked_add(4)?;
    u32::try_from(value).ok().filter(|value| *value > 0)
}

/// The realization of the `LOGFONTW` a profile carries at `offset`. # C: O(1) after first use
fn realize_profile_face(bytes: &[u8], offset: usize) -> Option<std::sync::Arc<super::select::Realized>> {
    let face = abi::LogicalFace::from_logfont(bytes.get(offset..)?)?;
    super::select::realize(integer(bytes, offset)?, integer(bytes, offset + 4)?, integer(bytes, offset + 16)?,
        u32::from(bytes[offset + 20] != 0), &face)
}

pub(super) fn normalize(input: &[u16], size: u32) -> Option<Vec<u8>> {
    if input.len() != abi::NONCLIENT_BYTES as usize / 2 || !matches!(size, abi::NONCLIENT_BYTES | abi::NONCLIENT_LEGACY_BYTES) { return None; }
    let mut bytes: Vec<u8> = input.iter().flat_map(|w| w.to_le_bytes()).collect();
    if integer(&bytes, 0)? as u32 != size { return None; }
    for (offset, minimum) in [(4, 1), (8, 8), (12, 8), (16, 8)] {
        let value = integer(&bytes, offset)?.max(minimum); put(&mut bytes, offset, value);
    }
    for (offset, height_field, external) in [(24, 20, false), (124, 120, false), (224, 220, true)] {
        let realized = realize_profile_face(&bytes, offset)?;
        let tm = realized.font.text_metrics_w(integer(&bytes, offset + 16)?, u32::from(bytes[offset + 20] != 0)).ok()?;
        let height = 2i32.checked_add(integer(&tm, 0)?)?.checked_add(if external { integer(&tm, 16)? } else { 0 })?;
        let height = integer(&bytes, height_field)?.max(height);
        put(&mut bytes, height_field, height);
    }
    bytes.truncate(size as usize);
    Some(bytes)
}
