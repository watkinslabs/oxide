//! Windows bitmap font resources: the `FNT` records a `.fon` executable
//! carries (or a bare `.fnt` file), parsed into owned glyph columns.
//!
//! Layout per the Windows 3.x font file format: a version 2 header is 118
//! bytes with `{width u16, offset u16}` character entries, version 3 is 148
//! bytes with `{width u16, offset u32}` entries; `last - first + 2` entries
//! (the last is the absolute space). A glyph is `ceil(width / 8)` byte
//! columns of `pixel_height` rows, most significant bit leftmost.

const MZ: &[u8; 2] = b"MZ";
const NE: &[u8; 2] = b"NE";
/// `IMAGE_DOS_HEADER.e_lfanew`.
const DOS_NEW_HEADER: usize = 0x3c;
/// NE header offset of the resource table offset (relative to the NE header).
const NE_RESOURCE_TABLE: usize = 0x24;
/// `RT_FONT | 0x8000`: an integer resource type id.
const NE_RT_FONT: u16 = 0x8008;
const NE_TYPE_INFO_BYTES: usize = 8;
const NE_NAME_INFO_BYTES: usize = 12;
const VERSION_2: u16 = 0x200;
const VERSION_3: u16 = 0x300;
const HEADER_2_BYTES: usize = 118;
const HEADER_3_BYTES: usize = 148;
/// `dfType` bit 0: a vector font, which carries no bitmaps.
const TYPE_VECTOR: u16 = 1;
const MAX_FACE_NAME: usize = 64;
/// The weight from which the bitmap face reports a bold style.
const BOLD_STYLE_WEIGHT: u16 = 800;

/// The `FNT` header fields a realization reads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FntHeader {
    pub version: u16, pub points: u16, pub vertical_res: u16, pub horizontal_res: u16,
    pub ascent: u16, pub internal_leading: u16, pub external_leading: u16,
    pub italic: u8, pub underline: u8, pub strike_out: u8, pub weight: u16, pub charset: u8,
    pub pixel_width: u16, pub pixel_height: u16, pub pitch_and_family: u8,
    pub avg_width: u16, pub max_width: u16,
    pub first_char: u8, pub last_char: u8, pub default_char: u8, pub break_char: u8,
    pub face: Vec<u16>,
}

/// One bitmap face: its header and each character's columns, in character
/// order from `first_char`; the last glyph is the absolute space.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BitmapFace { pub header: FntHeader, pub glyphs: Vec<BitmapGlyph> }

/// One character: its advance (the cell width) and its rows, one byte per
/// pixel, `0` or `1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BitmapGlyph { pub width: u16, pub pixels: Vec<u8> }

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> { Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?)) }
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> { Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?)) }

/// The `FNT` records of one file: every font resource of a `.fon`
/// executable in resource order, or the file itself when it is a bare
/// `.fnt`. Empty for anything else. # C: O(resources)
pub fn font_resources(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.get(..2) == Some(MZ) { return ne_fonts(bytes).unwrap_or_default(); }
    if matches!(u16_at(bytes, 0), Some(VERSION_2 | VERSION_3)) { return vec![bytes]; }
    Vec::new()
}

fn ne_fonts(bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let ne = u32_at(bytes, DOS_NEW_HEADER)? as usize;
    if bytes.get(ne..ne + 2)? != NE { return None; }
    let mut at = ne.checked_add(usize::from(u16_at(bytes, ne + NE_RESOURCE_TABLE)?))?;
    let shift = u32::from(u16_at(bytes, at)?);
    if shift >= 16 { return None; }
    at += 2;
    let mut fonts = Vec::new();
    loop {
        let kind = u16_at(bytes, at)?;
        if kind == 0 { break; }
        let count = usize::from(u16_at(bytes, at + 2)?);
        at += NE_TYPE_INFO_BYTES;
        for index in 0..count {
            let entry = at + index * NE_NAME_INFO_BYTES;
            if kind != NE_RT_FONT { continue; }
            let offset = (usize::from(u16_at(bytes, entry)?)) << shift;
            let length = (usize::from(u16_at(bytes, entry + 2)?)) << shift;
            fonts.push(bytes.get(offset..offset.checked_add(length)?)?);
        }
        at += count * NE_NAME_INFO_BYTES;
    }
    Some(fonts)
}

impl FntHeader {
    /// Parse the header of one `FNT` record; vector fonts are refused. # C: O(face name)
    pub fn parse(fnt: &[u8]) -> Option<Self> {
        let version = u16_at(fnt, 0)?;
        if !matches!(version, VERSION_2 | VERSION_3) || u16_at(fnt, 66)? & TYPE_VECTOR != 0 { return None; }
        let face_offset = u32_at(fnt, 105)? as usize;
        let face = fnt.get(face_offset..)?.iter().take(MAX_FACE_NAME).take_while(|byte| **byte != 0)
            .map(|byte| u16::from(*byte)).collect();
        Some(Self { version, points: u16_at(fnt, 68)?, vertical_res: u16_at(fnt, 70)?, horizontal_res: u16_at(fnt, 72)?,
            ascent: u16_at(fnt, 74)?, internal_leading: u16_at(fnt, 76)?, external_leading: u16_at(fnt, 78)?,
            italic: *fnt.get(80)?, underline: *fnt.get(81)?, strike_out: *fnt.get(82)?, weight: u16_at(fnt, 83)?,
            charset: *fnt.get(85)?, pixel_width: u16_at(fnt, 86)?, pixel_height: u16_at(fnt, 88)?,
            pitch_and_family: *fnt.get(90)?, avg_width: u16_at(fnt, 91)?, max_width: u16_at(fnt, 93)?,
            first_char: *fnt.get(95)?, last_char: *fnt.get(96)?, default_char: *fnt.get(97)?, break_char: *fnt.get(98)?, face })
    }

    /// The face's bold style, as the bitmap driver names it. # C: O(1)
    pub fn bold_style(&self) -> bool { self.weight >= BOLD_STYLE_WEIGHT }

    /// The style name the bitmap driver gives the face. # C: O(1)
    pub fn style_name(&self) -> &'static str {
        match (self.bold_style(), self.italic != 0) { (false, false) => "Regular", (true, false) => "Bold",
            (false, true) => "Italic", (true, true) => "Bold Italic" }
    }
}

impl BitmapFace {
    /// Parse one `FNT` record with every glyph's columns. # C: O(glyph pixels)
    pub fn parse(fnt: &[u8]) -> Option<Self> {
        let header = FntHeader::parse(fnt)?;
        if header.last_char < header.first_char { return None; }
        let (table, entry) = if header.version == VERSION_3 { (HEADER_3_BYTES, 6) } else { (HEADER_2_BYTES, 4) };
        let rows = usize::from(header.pixel_height);
        let count = usize::from(header.last_char - header.first_char) + 2;
        let mut glyphs = Vec::with_capacity(count);
        for index in 0..count {
            let at = table + index * entry;
            let width = u16_at(fnt, at)?;
            let offset = if header.version == VERSION_3 { u32_at(fnt, at + 2)? as usize } else { usize::from(u16_at(fnt, at + 2)?) };
            let columns = usize::from(width).div_ceil(8);
            let mut pixels = vec![0u8; usize::from(width) * rows];
            for column in 0..columns {
                let bits = fnt.get(offset + column * rows..offset + (column + 1) * rows)?;
                for (row, byte) in bits.iter().enumerate() {
                    for bit in 0..8 {
                        let x = column * 8 + bit;
                        if x < usize::from(width) && byte & (0x80 >> bit) != 0 { pixels[row * usize::from(width) + x] = 1; }
                    }
                }
            }
            glyphs.push(BitmapGlyph { width, pixels });
        }
        Some(Self { header, glyphs })
    }

    /// Glyph index of one byte character code: the bitmap driver's
    /// `code - first + 1`, `0` (the default character) outside the face's
    /// range. # C: O(1)
    pub fn glyph_index(&self, code: u32) -> u16 {
        let (first, last) = (u32::from(self.header.first_char), u32::from(self.header.last_char));
        if code < first || code > last { 0 } else { (code - first + 1) as u16 }
    }

    /// The glyph one index draws: index 0 is the default character. # C: O(1)
    pub fn glyph(&self, index: u16) -> Option<&BitmapGlyph> {
        let slot = if index == 0 { usize::from(self.header.default_char) } else { usize::from(index) - 1 };
        self.glyphs.get(slot)
    }

    /// Glyph indices the face defines, the default character's included. # C: O(1)
    pub fn glyph_count(&self) -> u16 { (usize::from(self.header.last_char - self.header.first_char) + 2) as u16 }
}

#[cfg(test)]
#[path = "tests/fnt.rs"]
pub(crate) mod tests;
