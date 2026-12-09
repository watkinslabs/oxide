//! Face selection (`31ge§12`): one logical font resolved to one listed face
//! by the reference's ladder.
//!
//! | step | rule |
//! |---|---|
//! | 1 | face name `Symbol` forces the symbol charset |
//! | 2 | requested charset → signature mask (`DEFAULT_CHARSET` none) |
//! | 3 | named face: substitute (its charset replaces the request's), family by name, family by substitute, any face by full name |
//! | 4 | no mask: the ANSI code page's mask |
//! | 5 | default families for the pitch and family (outline only), every family outline only, every family bitmaps too; with no match, again with no mask; a vertical request last tries horizontal |
//! | 6 | within a family: fewest italic/bold mismatches; a bitmap face nearest the height without exceeding it |
//! | 7 | no mask after selection: the ANSI charset when the face carries it, else the face's first charset |
use syscall::nt_native_gdi::LogicalFace;
use super::family::charset::{by_charset, by_codepage, by_signature};
use super::font_list::{name_cmp, Face, FontList, FACE_COMPARE_UNITS, FULL_COMPARE_UNITS};

pub(super) const SYMBOL_CHARSET: u8 = 2;
pub(super) const DEFAULT_CHARSET: u8 = 1;
const FIXED_PITCH: u8 = 0x01;
const FAMILY_MASK: u8 = 0xf0;
const FF_ROMAN: u8 = 0x10;
const FF_MODERN: u8 = 0x30;
/// `lfWeight` above which a request is bold.
const BOLD_THRESHOLD: i32 = 550;
const VERTICAL: u16 = b'@' as u16;
pub(super) const DEFAULT_SERIF: [&str; 3] = ["Times New Roman", "Liberation Serif", "Bitstream Vera Serif"];
pub(super) const DEFAULT_FIXED: [&str; 3] = ["Courier New", "Liberation Mono", "Bitstream Vera Sans Mono"];
pub(super) const DEFAULT_SANS: [&str; 3] = ["Arial", "Liberation Sans", "Bitstream Vera Sans"];

/// The logical font being realized: its face fields and the size and style
/// fields selection reads.
#[derive(Clone, Copy, Debug)]
pub(super) struct Want { pub face: LogicalFace, pub height: i32, pub weight: i32, pub italic: bool, pub can_use_bitmap: bool }

/// The selected face, the name the realization reports, and the charset
/// and code page it realizes with.
#[derive(Clone)]
pub(super) struct Choice { pub face: Face, pub name: Vec<u16>, pub charset: u8, pub codepage: u32 }

/// `CHARSETINFO`: charset, code page, signature mask (0 = none).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Csi { charset: u32, codepage: u32, fs: u32 }

fn from_charset(charset: u32) -> Option<Csi> { by_charset(charset).map(|e| Csi { charset: e.0, codepage: e.1, fs: e.2 }) }
fn from_codepage(codepage: u32) -> Option<Csi> { by_codepage(codepage).map(|e| Csi { charset: e.0, codepage: e.1, fs: e.2 }) }

fn can_select(face: &Face, fs: u32, can_use_bitmap: bool) -> bool {
    (face.meta.scalable || can_use_bitmap) && (fs == 0 || fs & face.meta.csb0() != 0)
}

/// The best face of one family's faces for the request. # C: O(family faces)
pub(super) fn best_in_family(faces: &[Face], want: &Want, fs: u32, can_use_bitmap: bool) -> Option<Face> {
    let (it, bd) = (u32::from(want.italic), u32::from(want.weight > BOLD_THRESHOLD));
    let (mut best, mut best_bitmap): (Option<&Face>, Option<&Face>) = (None, None);
    let (mut best_score, mut best_diff) = (4u32, 0i32);
    for face in faces {
        let score = (u32::from(face.meta.italic()) ^ it) + (u32::from(face.meta.bold()) ^ bd);
        if !can_select(face, fs, can_use_bitmap) || score > best_score { continue; }
        best_score = score;
        best = Some(face);
        if face.meta.scalable && score == 0 { break; }
        if !face.meta.scalable {
            let size = face.meta.size;
            let diff = if want.height > 0 { want.height - size.height } else { -want.height - (size.height - size.internal_leading) };
            if best_bitmap.is_none() || (best_diff > 0 && diff >= 0 && diff < best_diff) || (best_diff < 0 && diff > best_diff) {
                best_diff = diff;
                best_bitmap = Some(face);
                if score == 0 && diff == 0 { break; }
            }
        }
    }
    let best = best?;
    if best.meta.scalable { Some(best.clone()) } else { best_bitmap.cloned() }
}

/// A family's faces by name, or a replacement's under the replaced name. # C: O(faces)
fn family(list: &FontList, name: &[u16]) -> Option<(Vec<u16>, Vec<Face>)> {
    let faces = list.family_faces(name);
    if !faces.is_empty() { return Some((faces[0].family.clone(), faces)); }
    let (from, to) = list.replacements.iter().find(|(from, _)| name_cmp(from, name, FACE_COMPARE_UNITS).is_eq())?;
    let faces = list.family_faces(to);
    (!faces.is_empty()).then(|| (from.clone(), faces))
}

fn by_name(list: &FontList, name: &[u16], subst: Option<&[u16]>, want: &Want, fs: u32, orig: &mut Option<Vec<u16>>) -> Option<Face> {
    for candidate in [Some(name), subst].into_iter().flatten() {
        if let Some((family_name, faces)) = family(list, candidate) {
            if let Some(face) = best_in_family(&faces, want, fs, want.can_use_bitmap) {
                if !name_cmp(&family_name, &face.family, FACE_COMPARE_UNITS).is_eq() { *orig = Some(family_name); }
                return Some(face);
            }
        }
    }
    list.faces().into_iter().find(|face| name_cmp(&face.full_name(), name, FACE_COMPARE_UNITS).is_eq() && can_select(face, fs, want.can_use_bitmap))
}

/// The default families a pitch and family falls back to. # C: O(1)
pub(super) fn fallbacks(pitch_and_family: u8) -> &'static [&'static str; 3] {
    if pitch_and_family & FIXED_PITCH != 0 || pitch_and_family & FAMILY_MASK == FF_MODERN { &DEFAULT_FIXED }
    else if pitch_and_family & FAMILY_MASK == FF_ROMAN { &DEFAULT_SERIF } else { &DEFAULT_SANS }
}

fn any_face(list: &FontList, want: &Want, fs: u32, vertical: bool) -> Option<Face> {
    for name in fallbacks(want.face.pitch_and_family) {
        let mut units: Vec<u16> = name.encode_utf16().collect();
        if vertical { units.insert(0, VERTICAL); }
        if let Some((_, faces)) = family(list, &units) {
            if let Some(face) = best_in_family(&faces, want, fs, false) { return Some(face); }
        }
    }
    let families = list.family_names();
    for bitmap in [false, true] {
        if bitmap && !want.can_use_bitmap { break; }
        for name in families.iter().filter(|name| (name.first() == Some(&VERTICAL)) == vertical) {
            if let Some(face) = best_in_family(&list.family_faces(name), want, fs, bitmap) { return Some(face); }
        }
    }
    None
}

/// The charset a face realizes with when the request named none. # C: O(32)
fn nearest(face: &Face, ansi_cp: u32) -> Csi {
    if let Some(csi) = from_codepage(ansi_cp).filter(|csi| csi.fs & face.meta.csb0() != 0) { return csi; }
    for bit in 0..32 {
        let mask = 1u32 << bit;
        if face.meta.csb0() & mask != 0 {
            if let Some(entry) = by_signature(mask) { return Csi { charset: entry.0, codepage: entry.1, fs: entry.2 }; }
        }
    }
    Csi { charset: u32::from(DEFAULT_CHARSET), codepage: ansi_cp, fs: 0 }
}

/// Select the face one logical font realizes. # C: O(faces log faces)
pub(super) fn select(list: &FontList, want: &Want, ansi_cp: u32) -> Option<Choice> {
    let mut want = *want;
    let symbol: Vec<u16> = "Symbol".encode_utf16().collect();
    let name: Vec<u16> = want.face.face_name().to_vec();
    if name_cmp(&name, &symbol, usize::MAX).is_eq() { want.face.charset = SYMBOL_CHARSET; }
    let vertical = name.first() == Some(&VERTICAL);
    let mut csi = from_charset(u32::from(want.face.charset)).unwrap_or_default();
    let mut orig = None;
    let mut substituted = false;
    let mut chosen = None;
    if !name.is_empty() {
        let subst = list.subst(&name, i32::from(want.face.charset)).cloned();
        if let Some(subst) = &subst {
            if subst.to_charset != -1 { csi = from_charset(subst.to_charset as u32).unwrap_or(csi); }
            substituted = true;
        }
        chosen = by_name(list, &name, subst.as_ref().map(|s| s.to.as_slice()), &want, csi.fs, &mut orig);
    }
    let face = match chosen {
        Some(face) => face,
        None => {
            substituted = false;
            if csi.fs == 0 { csi = from_codepage(ansi_cp).unwrap_or_default(); }
            let mut found = any_face(list, &want, csi.fs, vertical);
            if found.is_none() && csi.fs != 0 { csi.fs = 0; found = any_face(list, &want, 0, vertical); }
            if found.is_none() && vertical { found = any_face(list, &want, csi.fs, false); }
            found?
        }
    };
    if csi.fs == 0 { csi = nearest(&face, ansi_cp); }
    let reported = if substituted { name.iter().copied().take(FULL_COMPARE_UNITS).collect() } else { orig.unwrap_or_else(|| face.family.clone()) };
    Some(Choice { face, name: reported, charset: csi.charset as u8, codepage: csi.codepage })
}

/// The integer row scale a bitmap face is realized at for a logical
/// height: the jump to a larger multiple waits until the multiple is within
/// a quarter cell of the request, and the first doubling one row longer.
/// # C: O(1)
pub(super) fn bitmap_scale(height: i32, face_height: i32, internal_leading: i32) -> i32 {
    if face_height <= 0 { return 1; }
    let diff = if height > 0 { height - face_height } else { -height - (face_height - internal_leading) };
    let target = if height != 0 { diff } else { 0 } + face_height;
    let mut scale = (target + face_height - 1) / face_height;
    let scaled = scale * face_height;
    if scale > 2 && scaled - target > face_height / 4 { scale -= 1; }
    else if scale == 2 && scaled - target > face_height / 4 - 1 { scale -= 1; }
    scale.max(1)
}

#[cfg(test)]
#[path = "matching_tests.rs"]
mod tests;
