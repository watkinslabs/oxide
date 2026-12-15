//! Enumeration records built from the registered faces and their signatures.
use super::{charset, muldiv, put, put16, put_name, read};
use super::super::native::font_height::{table, word};
use super::super::registry::{self, Face};
use super::super::font_list::{name_cmp, name_eq, FACE_COMPARE_UNITS};
use syscall::nt_native_gdi as abi;
use windows_gdi::{BitmapScale, CodePage, Identity, RasterFont};

const ENTRY: usize = abi::ENUM_ENTRY_BYTES as usize;
const LOGFONT: usize = 4;
const FULL_NAME: usize = 96;
const STYLE_NAME: usize = 224;
const SCRIPT: usize = 288;
const METRICS: usize = 352;
const FACE_UNITS: usize = 32;
const FULL_UNITS: usize = 64;
/// The enumeration realization the reference reports every face at.
const ENUM_PPEM: i32 = 32;
/// The em size an outline face is realized at for its enumeration metrics.
const ENUM_EM: i32 = 4096;
const OUT_STROKE_PRECIS: u8 = 3;
const CLIP_STROKE_PRECIS: u8 = 2;
const DRAFT_QUALITY: u8 = 1;

/// Pitch and family bits the reference carries into the logical font.
const PITCH_FAMILY_MASK: u8 = 0xf1;
const TMPF_VECTOR: u8 = 0x02;
const TMPF_TRUETYPE: u8 = 0x04;
const TMPF_DEVICE: u8 = 0x08;
const TRUETYPE_FONTTYPE: u32 = 0x0004;
const DEVICE_FONTTYPE: u32 = 0x0002;
const RASTER_FONTTYPE: u32 = 0x0001;
const SIGNATURE_BYTES: usize = 24;

fn signature(face: &Face) -> [u32; 6] { face.meta.fs }

/// The realization one face is enumerated at: an outline face at its em
/// square, a bitmap face at its own size. The `TEXTMETRICW` record, the em
/// size, the cell height and the average width the record reports.
/// # C: O(font)
fn enum_metrics(face: &Face) -> Option<([u8; 60], i32, i32, i32)> {
    *face.cache.enum_metrics.get_or_init(|| compute_enum_metrics(face))
}

fn compute_enum_metrics(face: &Face) -> Option<([u8; 60], i32, i32, i32)> {
    let identity = Identity { pitch_and_family: face.meta.pitch_and_family, ..Identity::default() };
    match &face.meta.bitmap {
        Some(bitmap) => {
            let codepage = std::sync::Arc::new(CodePage::identity(0));
            let realized = RasterFont::from_bitmap(std::sync::Arc::clone(bitmap), BitmapScale { scale_y: 1, scale_x: 1.0, fake_bold: false }, codepage);
            let tm = realized.with_identity(Identity { charset: bitmap.header.charset, ..identity }).text_metrics_w().ok()?;
            let (height, leading, average) = (read(&tm, 0)?, read(&tm, 12)?, read(&tm, 20)?);
            Some((tm, height - leading, height, average))
        }
        None => {
            // Realized at the preferred enumeration em size when it is a
            // whole multiple of the face's em square, else at the em square;
            // the cell height is quoted per em square.
            let em = word(table(&face.bytes, b"head")?, 18)? as i32;
            if em <= 0 { return None; }
            let ppem = if ENUM_EM % em == 0 { ENUM_EM } else { em };
            let tm = RasterFont::from_outline_height(&face.outline()?, -ppem).ok()?.with_identity(identity).text_metrics_w().ok()?;
            let average = word(table(&face.bytes, b"OS/2")?, 2)? as i16 as i32;
            Some((tm, em, read(&tm, 0)? / (ppem / em), average))
        }
    }
}

/// One enumeration record for a face. # C: O(font)
fn record(face: &Face, charset: &charset::EnumCharset, oem: bool, family_override: Option<&[u16]>) -> Option<Vec<u8>> {
    let (tm, em, cell_height, average_width) = enum_metrics(face)?;
    let mut entry = vec![0u8; ENTRY];
    entry[METRICS + 28..METRICS + 60].copy_from_slice(&tm[28..60]);
    if face.meta.scalable {
        // Scaled from the realization's own cell, not the per-em cell.
        let height = muldiv(ENUM_PPEM, cell_height, em);
        let realized = read(&tm, 0)?;
        let scale = |value: i32| muldiv(height, value, realized);
        let ascent = scale(read(&tm, 4)?);
        for (offset, value) in [(0, height), (4, ascent), (8, height - ascent), (12, scale(read(&tm, 12)?)),
            (16, scale(read(&tm, 16)?)), (20, scale(read(&tm, 20)?)), (24, scale(read(&tm, 24)?))] {
            put(&mut entry, METRICS + offset, value);
        }
    } else {
        entry[METRICS..METRICS + 28].copy_from_slice(&tm[..28]);
    }
    let charset_id = if oem { charset::OEM_CHARSET } else { charset.charset };
    entry[METRICS + 56] = charset_id as u8;
    put(&mut entry, METRICS + 60, face.meta.ntm_flags as i32);
    put(&mut entry, METRICS + 64, em);
    put(&mut entry, METRICS + 68, cell_height);
    put(&mut entry, METRICS + 72, average_width);
    for (index, value) in signature(face).into_iter().enumerate() {
        put(&mut entry, METRICS + 76 + index * 4, value as i32);
    }
    debug_assert_eq!(METRICS + 76 + SIGNATURE_BYTES, ENTRY);
    let pitch = entry[METRICS + 55];
    let mut kind = 0;
    if pitch & TMPF_TRUETYPE != 0 { kind |= TRUETYPE_FONTTYPE; }
    if pitch & TMPF_DEVICE != 0 { kind |= DEVICE_FONTTYPE; }
    if pitch & TMPF_VECTOR == 0 { kind |= RASTER_FONTTYPE; }
    put(&mut entry, 0, kind as i32);
    let logical_height = read(&entry, METRICS)?;
    put(&mut entry, LOGFONT, logical_height);
    let average = read(&entry, METRICS + 20)?;
    put(&mut entry, LOGFONT + 4, average);
    put(&mut entry, LOGFONT + 16, read(&tm, 28)?);
    entry[LOGFONT + 20] = entry[METRICS + 52];
    entry[LOGFONT + 21] = entry[METRICS + 53];
    entry[LOGFONT + 22] = entry[METRICS + 54];
    entry[LOGFONT + 23] = charset_id as u8;
    entry[LOGFONT + 24] = OUT_STROKE_PRECIS;
    entry[LOGFONT + 25] = CLIP_STROKE_PRECIS;
    entry[LOGFONT + 26] = DRAFT_QUALITY;
    entry[LOGFONT + 27] = (pitch & PITCH_FAMILY_MASK) + 1;
    let names = face.names()?;
    put_name(&mut entry, LOGFONT + 28, FACE_UNITS, family_override.unwrap_or(&names[0]));
    put_name(&mut entry, FULL_NAME, FULL_UNITS, &names[1]);
    put_name(&mut entry, STYLE_NAME, FACE_UNITS, &names[2]);
    put16(&mut entry, SCRIPT, if oem { charset::OEM_SCRIPT } else { charset.script } as u16);
    Some(entry)
}

/// A face matches by its family name or its full name. # C: O(name)
fn matches(face: &Face, name: &[u16]) -> bool {
    let equal = |value: &[u16]| name_cmp(value, name, FACE_COMPARE_UNITS).is_eq();
    face.names().is_some_and(|names| equal(&names[0]) || equal(&names[1])
        || face.meta.family_secondary.as_ref().is_some_and(|alias| equal(alias)))
}

/// Enumerate faces, writing whole records only while the caller's buffer holds
/// them, and always reporting the byte count of every face found. A named
/// request enumerates the substitute's faces under the requested name.
/// # C: O(faces)
pub(super) fn execute(request: &abi::QueryRequest, input: &[u16]) -> Option<(u32, Vec<u8>)> {
    let faces = registry::faces();
    let charsets = charset::list(request.first);
    let requested: Vec<u16> = input.iter().copied().take_while(|unit| *unit != 0).collect();
    let subst = if requested.is_empty() { None } else {
        registry::list().subst(&requested, request.first as i32).map(|subst| subst.to.clone()) };
    let name = subst.clone().unwrap_or_else(|| requested.clone());
    let capacity = (request.capacity / abi::ENUM_ENTRY_BYTES) as usize;
    let mut selected: Vec<&Face> = Vec::new();
    if name.is_empty() {
        for face in &faces {
            if selected.last().is_none_or(|other| !name_eq(&other.family, &face.family)) { selected.push(face); }
        }
    } else {
        selected.extend(faces.iter().filter(|face| matches(face, &name)));
    }
    let family_override = subst.is_some().then_some(requested.as_slice());
    let mut found = 0u32;
    let mut records = Vec::new();
    for face in selected {
        let mask = signature(face)[4];
        let oem = mask == 0;
        for charset in &charsets {
            if !oem {
                if mask & charset.mask == 0 { continue; }
                if charset.charset == charset::DEFAULT_CHARSET && mask & !charset.mask != 0 { continue; }
            }
            let Some(entry) = record(face, charset, oem, family_override) else { continue; };
            if request.output != 0 && (found as usize) < capacity { records.extend_from_slice(&entry); }
            found += 1;
            if oem { break; }
        }
    }
    let mut data = Vec::with_capacity(4 + records.len());
    data.extend_from_slice(&found.saturating_mul(abi::ENUM_ENTRY_BYTES).to_le_bytes());
    data.extend_from_slice(&records);
    Some((u32::from(request.output == 0 || found as usize <= capacity), data))
}
