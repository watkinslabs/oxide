//! What the font list knows of one face without realizing it: names,
//! style flags, weight, signature, pitch and family, and a bitmap face's
//! size, read from an outline file's tables or a bitmap record's header.
use std::sync::Arc;
use super::native::font_height::{table, word};
use super::registry::{english_secondary_face_name, face_name};
use windows_gdi::fnt::{BitmapFace, FntHeader};

pub(super) const NTM_ITALIC: u32 = 0x0000_0001;
pub(super) const NTM_BOLD: u32 = 0x0000_0020;
pub(super) const NTM_REGULAR: u32 = 0x0000_0040;
pub(super) const NTM_PS_OPENTYPE: u32 = 0x0002_0000;
pub(super) const FW_NORMAL: i32 = 400;
pub(super) const FW_BOLD: i32 = 700;
pub(super) const FS_LATIN1: u32 = 0x0000_0001;
pub(super) const FS_SYMBOL: u32 = 0x8000_0000;
/// Code pages whose faces also enumerate as a vertical `@` family.
pub(super) const FS_DBCS_MASK: u32 = 0x0002_0000 | 0x0004_0000 | 0x0008_0000 | 0x0010_0000 | 0x0020_0000;
const TMPF_FIXED_PITCH: u8 = 0x01;
const TMPF_VECTOR: u8 = 0x02;
const TMPF_TRUETYPE: u8 = 0x04;
const TMPF_DEVICE: u8 = 0x08;
const FF_ROMAN: u8 = 0x10;
const FF_SWISS: u8 = 0x20;
const FF_MODERN: u8 = 0x30;
const FF_SCRIPT: u8 = 0x40;
const FF_DECORATIVE: u8 = 0x50;
/// PANOSE bytes the pitch and family derive from: family kind, serif style, proportion.
const PAN_FAMILYTYPE: usize = 0;
const PAN_SERIFSTYLE: usize = 1;
const PAN_PROPORTION: usize = 3;
const PAN_FAMILY_SCRIPT: u8 = 3;
const PAN_FAMILY_DECORATIVE: u8 = 4;
const PAN_PROP_MONOSPACED: u8 = 9;
const PAN_SERIF_COVE: u8 = 2;
const PAN_SERIF_TRIANGLE: u8 = 10;
const PAN_SERIF_NORMAL_SANS: u8 = 11;
const PAN_SERIF_ROUNDED: u8 = 15;
/// `OS/2` field offsets.
const OS2_VERSION: usize = 0;
const OS2_WEIGHT: usize = 4;
const OS2_PANOSE: usize = 32;
const OS2_UNICODE_RANGE: usize = 42;
const OS2_FS_SELECTION: usize = 62;
const OS2_FIRST_CHAR: usize = 64;
const OS2_CODEPAGE_RANGE: usize = 78;
const OS2_VERSION_ABSENT: u16 = 0xffff;
const FS_SELECTION_ITALIC: u16 = 0x0001;
const FS_SELECTION_BOLD: u16 = 0x0020;
const FS_SELECTION_OBLIQUE: u16 = 0x0200;
const MAC_STYLE_BOLD: u16 = 0x0001;
const MAC_STYLE_ITALIC: u16 = 0x0002;
const NAME_FAMILY: u16 = 1;
const NAME_STYLE: u16 = 2;
const NAME_FULL: u16 = 4;
/// First character range of a symbol face's `OS/2` version 0 record.
const SYMBOL_FIRST: std::ops::Range<u16> = 0xf000..0xf100;

/// A bitmap face's one size: cell height and internal leading in pixels.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct BitmapSize { pub height: i32, pub internal_leading: i32, pub y_ppem: i32 }

/// Everything selection reads of one face.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct FaceMeta {
    pub family: Vec<u16>, pub style: Vec<u16>, pub full: Vec<u16>,
    pub family_secondary: Option<Vec<u16>>,
    pub ntm_flags: u32, pub weight: i32, pub scalable: bool, pub size: BitmapSize,
    /// `FONTSIGNATURE`: four Unicode ranges then two code page masks.
    pub fs: [u32; 6],
    pub version: u32, pub pitch_and_family: u8,
    /// A face realized from a bitmap record rather than an outline file.
    pub bitmap: Option<Arc<BitmapFace>>,
}

impl FaceMeta {
    pub fn italic(&self) -> bool { self.ntm_flags & NTM_ITALIC != 0 }
    pub fn bold(&self) -> bool { self.ntm_flags & NTM_BOLD != 0 }
    pub fn csb0(&self) -> u32 { self.fs[4] }
}

fn u32_be(bytes: &[u8], at: usize) -> Option<u32> { Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?)) }

/// The faces one file holds: one per bitmap record of a `.fon`/`.fnt`, the
/// outline face of an SFNT file, nothing for anything else. # C: O(file)
pub(super) fn parse(bytes: &[u8], allow_bitmap: bool) -> Vec<FaceMeta> {
    if let Some(face) = outline(bytes) { return vec![face]; }
    if !allow_bitmap { return Vec::new(); }
    windows_gdi::fnt::font_resources(bytes).into_iter().filter_map(bitmap).collect()
}

/// An SFNT outline face. # C: O(name table)
pub(super) fn outline(bytes: &[u8]) -> Option<FaceMeta> {
    let head = table(bytes, b"head")?;
    let family = face_name(bytes, NAME_FAMILY)?;
    let style = face_name(bytes, NAME_STYLE).unwrap_or_else(|| "Regular".encode_utf16().collect());
    let full = face_name(bytes, NAME_FULL).unwrap_or_else(|| {
        let mut full = family.clone(); full.push(u16::from(b' ')); full.extend_from_slice(&style); full });
    let os2 = table(bytes, b"OS/2").filter(|os2| word(os2, OS2_VERSION) != Some(OS2_VERSION_ABSENT));
    let (bold, italic) = match os2 {
        Some(os2) => { let selection = word(os2, OS2_FS_SELECTION)?;
            (selection & FS_SELECTION_BOLD != 0, selection & (FS_SELECTION_ITALIC | FS_SELECTION_OBLIQUE) != 0) }
        None => { let style = word(head, 44)?; (style & MAC_STYLE_BOLD != 0, style & MAC_STYLE_ITALIC != 0) }
    };
    let mut ntm_flags = if italic { NTM_ITALIC } else { 0 } | if bold { NTM_BOLD } else { 0 };
    if ntm_flags == 0 { ntm_flags = NTM_REGULAR; }
    if table(bytes, b"CFF ").is_some() { ntm_flags |= NTM_PS_OPENTYPE; }
    let weight = match os2 { Some(os2) => i32::from(word(os2, OS2_WEIGHT)?), None => if bold { FW_BOLD } else { FW_NORMAL } };
    let family_secondary = english_secondary_face_name(bytes, NAME_FAMILY);
    Some(FaceMeta { family, style, full, family_secondary, ntm_flags, weight, scalable: true, size: BitmapSize::default(),
        fs: signature(bytes, os2), version: u32_be(head, 4)?, pitch_and_family: outline_pitch(bytes, ntm_flags), bitmap: None })
}

/// The face's `FONTSIGNATURE`: its `OS/2` ranges, a version 0 record's
/// first character deciding symbol or Latin, and else its character maps.
/// # C: O(cmap records)
fn signature(bytes: &[u8], os2: Option<&[u8]>) -> [u32; 6] {
    let mut fs = [0u32; 6];
    if let Some(os2) = os2 {
        for index in 0..4 { fs[index] = u32_be(os2, OS2_UNICODE_RANGE + index * 4).unwrap_or(0); }
        if word(os2, OS2_VERSION) == Some(0) {
            fs[4] = if word(os2, OS2_FIRST_CHAR).is_some_and(|first| SYMBOL_FIRST.contains(&first)) { FS_SYMBOL } else { FS_LATIN1 };
        } else {
            fs[4] = u32_be(os2, OS2_CODEPAGE_RANGE).unwrap_or(0);
            fs[5] = u32_be(os2, OS2_CODEPAGE_RANGE + 4).unwrap_or(0);
        }
    }
    if fs[4] == 0 {
        for (platform, encoding) in cmap_encodings(bytes) {
            match (platform, encoding) {
                (0, _) | (3, 1) | (3, 10) | (1, 0) => fs[4] |= FS_LATIN1,
                (3, 0) => fs[4] |= FS_SYMBOL,
                _ => {}
            }
        }
    }
    fs
}

fn cmap_encodings(bytes: &[u8]) -> Vec<(u16, u16)> {
    let Some(cmap) = table(bytes, b"cmap") else { return Vec::new(); };
    let count = usize::from(word(cmap, 2).unwrap_or(0));
    (0..count).filter_map(|index| Some((word(cmap, 4 + index * 8)?, word(cmap, 6 + index * 8)?))).collect()
}

/// `tmPitchAndFamily` of an outline face: the inverted fixed-pitch bit,
/// the family its PANOSE classification names, vector and TrueType (or
/// device, for a PostScript-outline face). # C: O(1)
pub(super) fn outline_pitch(bytes: &[u8], ntm_flags: u32) -> u8 {
    let fixed = table(bytes, b"post").and_then(|post| u32_be(post, 12)).is_some_and(|value| value != 0);
    let os2 = table(bytes, b"OS/2");
    let panose = |index: usize| os2.and_then(|os2| os2.get(OS2_PANOSE + index).copied()).unwrap_or(0);
    let os2_absent = os2.and_then(|os2| word(os2, OS2_VERSION)).is_none_or(|version| version == OS2_VERSION_ABSENT);
    let mut pitch = if !fixed && (os2_absent || panose(PAN_PROPORTION) != PAN_PROP_MONOSPACED) { TMPF_FIXED_PITCH } else { 0 };
    pitch |= match panose(PAN_FAMILYTYPE) {
        PAN_FAMILY_SCRIPT => FF_SCRIPT,
        PAN_FAMILY_DECORATIVE => FF_DECORATIVE,
        _ if pitch == 0 || panose(PAN_PROPORTION) == PAN_PROP_MONOSPACED => { pitch = 0; FF_MODERN }
        _ => match panose(PAN_SERIFSTYLE) {
            PAN_SERIF_COVE..=PAN_SERIF_TRIANGLE => FF_ROMAN,
            PAN_SERIF_NORMAL_SANS..=PAN_SERIF_ROUNDED => FF_SWISS,
            _ => 0,
        },
    };
    pitch | TMPF_VECTOR | if ntm_flags & NTM_PS_OPENTYPE != 0 { TMPF_DEVICE } else { TMPF_TRUETYPE }
}

/// The `FONTSIGNATURE` code page bit of a bitmap face's charset. # C: O(1)
fn charset_signature(charset: u8) -> u32 {
    match charset {
        0 => FS_LATIN1, 238 => 0x2, 204 => 0x4, 161 => 0x8, 162 => 0x10, 177 => 0x20, 178 => 0x40, 186 => 0x80,
        163 => 0x100, 222 => 0x1_0000, 128 => 0x2_0000, 134 => 0x4_0000, 129 => 0x8_0000, 136 => 0x10_0000,
        130 => 0x20_0000, 2 => FS_SYMBOL, _ => 0,
    }
}

/// A bitmap face from one `FNT` record. Its bold flag follows the record's
/// weight above normal, as the reference fixes up the bitmap driver's own
/// (bold only from 800). # C: O(glyph pixels)
pub(super) fn bitmap(fnt: &[u8]) -> Option<FaceMeta> {
    let header = FntHeader::parse(fnt)?;
    let face = Arc::new(BitmapFace::parse(fnt)?);
    let family = header.face.clone();
    let style: Vec<u16> = header.style_name().encode_utf16().collect();
    let mut full = family.clone(); full.push(u16::from(b' ')); full.extend_from_slice(&style);
    let mut ntm_flags = if header.italic != 0 { NTM_ITALIC } else { 0 }
        | if header.bold_style() || i32::from(header.weight) > FW_NORMAL { NTM_BOLD } else { 0 };
    if ntm_flags == 0 { ntm_flags = NTM_REGULAR; }
    let weight = if ntm_flags & NTM_BOLD != 0 { FW_BOLD } else { FW_NORMAL };
    let mut fs = [0u32; 6];
    fs[4] = charset_signature(header.charset);
    let size = BitmapSize { height: i32::from(header.pixel_height), internal_leading: i32::from(header.internal_leading),
        y_ppem: i32::from(header.pixel_height) };
    Some(FaceMeta { family, style, full, family_secondary: None, ntm_flags, weight, scalable: false, size, fs, version: 0,
        pitch_and_family: header.pitch_and_family, bitmap: Some(face) })
}

#[cfg(test)]
#[path = "face_meta_tests.rs"]
mod tests;
