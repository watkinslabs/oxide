//! The face tables an outline realization's metrics come from (`OS/2`,
//! `hhea`, `head`, `cmap` encodings, `VDMX`), in design units, and the
//! size selection and fixed-point scaling the metrics use.

/// `OS/2` offsets.
const OS2_VERSION: usize = 0;
const OS2_AVG_WIDTH: usize = 2;
const OS2_WEIGHT: usize = 4;
const OS2_SELECTION: usize = 62;
const OS2_FIRST_CHAR: usize = 64;
const OS2_LAST_CHAR: usize = 66;
const OS2_WIN_ASCENT: usize = 74;
const OS2_WIN_DESCENT: usize = 76;
/// `fsSelection` italic and oblique bits.
const SELECTION_ITALIC: u16 = 0x0001;
const SELECTION_OBLIQUE: u16 = 0x0200;
/// `head` offsets.
const HEAD_EM: usize = 18;
const HEAD_X_MIN: usize = 36;
const HEAD_X_MAX: usize = 40;
const HEAD_MAC_STYLE: usize = 44;
const MAC_STYLE_ITALIC: u16 = 0x0002;
/// `hhea` offsets.
const HHEA_ASCENDER: usize = 4;
const HHEA_DESCENDER: usize = 6;
const HHEA_LINE_GAP: usize = 8;
/// `cmap` platform 3 encoding 0: the symbol encoding.
const CMAP_WINDOWS: u16 = 3;
const CMAP_SYMBOL: u16 = 0;
/// Largest em size a positive cell height may select.
const MAX_PPEM: i64 = (1 << 16) - 1;
/// Cell height a zero request stands for.
const DEFAULT_HEIGHT: i64 = 16;
/// 16.16 fixed-point one.
pub(crate) const FIXED_ONE: i64 = 1 << 16;

/// Design-unit metrics of one outline face; `None` from `parse` when the
/// face has no `OS/2`, `hhea` or `head` table.
#[derive(Clone, Debug)]
pub(crate) struct Sfnt {
    pub em: i64, pub win_ascent: i64, pub win_descent: i64,
    pub hhea_ascender: i64, pub hhea_descender: i64, pub line_gap: i64,
    pub avg_width: i64, pub x_min: i64, pub x_max: i64, pub weight: i64,
    pub first_char: u16, pub last_char: u16, pub symbol: bool, pub italic: bool,
    vdmx: Option<Vec<u8>>, vertical_substitutions: Vec<(u16, u16)>,
}

/// One realized size: its em size and, when the `VDMX` table names the
/// size, the exact ascent (`y_max`) and descent (`y_min`, negative).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Size { pub ppem: i64, pub vdmx: Option<(i64, i64)> }

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> { Some(u16::from_be_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?)) }
fn i16_at(bytes: &[u8], at: usize) -> Option<i64> { u16_at(bytes, at).map(|v| i64::from(v as i16)) }
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> { Some(u32::from_be_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?)) }

/// One table of face `index`: a collection's directory is found through its
/// header, a single face's at the start of the file. # C: O(tables)
pub(crate) fn table<'a>(bytes: &'a [u8], index: u32, tag: &[u8; 4]) -> Option<&'a [u8]> {
    let base = if bytes.get(..4)? == b"ttcf" { u32_at(bytes, 12usize.checked_add(index as usize * 4)?)? as usize } else { 0 };
    let count = u16_at(bytes, base + 4)? as usize;
    for entry in 0..count {
        let at = base + 12 + entry * 16;
        if bytes.get(at..at + 4)? != tag { continue; }
        let (offset, len) = (u32_at(bytes, at + 8)? as usize, u32_at(bytes, at + 12)? as usize);
        return bytes.get(offset..offset.checked_add(len)?);
    }
    None
}

fn has_symbol_cmap(cmap: &[u8]) -> bool {
    let count = u16_at(cmap, 2).unwrap_or(0) as usize;
    (0..count).any(|i| u16_at(cmap, 4 + i * 8) == Some(CMAP_WINDOWS) && u16_at(cmap, 6 + i * 8) == Some(CMAP_SYMBOL))
}

fn coverage(table: &[u8]) -> Option<Vec<u16>> {
    match u16_at(table, 0)? {
        1 => { let count = usize::from(u16_at(table, 2)?); (0..count).map(|i| u16_at(table, 4 + i * 2)).collect() }
        2 => {
            let count = usize::from(u16_at(table, 2)?);
            let mut glyphs = Vec::new();
            for i in 0..count {
                let at = 4 + i * 6;
                let start = u16_at(table, at)?;
                let end = u16_at(table, at + 2)?;
                glyphs.extend(start..=end);
            }
            Some(glyphs)
        }
        _ => None,
    }
}

/// Read Wine's vertical single-substitution feature (`vrt2`, then `vert`).
/// # C: O(GSUB feature and lookup records)
fn vertical_substitutions(bytes: &[u8], index: u32) -> Vec<(u16, u16)> {
    let Some(gsub) = table(bytes, index, b"GSUB") else { return Vec::new(); };
    let (feature_list, lookup_list) = (usize::from(u16_at(gsub, 6).unwrap_or(0)), usize::from(u16_at(gsub, 8).unwrap_or(0)));
    let feature_count = usize::from(u16_at(gsub, feature_list).unwrap_or(0));
    let mut feature = None;
    for wanted in [b"vrt2", b"vert"] {
        for i in 0..feature_count {
            let at = feature_list + 2 + i * 6;
            if gsub.get(at..at + 4) == Some(wanted) { feature = Some(feature_list + usize::from(u16_at(gsub, at + 4).unwrap_or(0))); break; }
        }
        if feature.is_some() { break; }
    }
    let Some(feature) = feature else { return Vec::new(); };
    let lookup_count = usize::from(u16_at(gsub, lookup_list).unwrap_or(0));
    let count = usize::from(u16_at(gsub, feature + 2).unwrap_or(0));
    let mut result = Vec::new();
    for i in 0..count {
        let lookup_index = usize::from(u16_at(gsub, feature + 4 + i * 2).unwrap_or(0));
        if lookup_index >= lookup_count { continue; }
        let lookup = lookup_list + usize::from(u16_at(gsub, lookup_list + 2 + lookup_index * 2).unwrap_or(0));
        if u16_at(gsub, lookup) != Some(1) { continue; }
        let sub_count = usize::from(u16_at(gsub, lookup + 4).unwrap_or(0));
        for j in 0..sub_count {
            let sub = lookup + usize::from(u16_at(gsub, lookup + 6 + j * 2).unwrap_or(0));
            let format = u16_at(gsub, sub).unwrap_or(0);
            let Some(glyphs) = coverage(gsub.get(sub + usize::from(u16_at(gsub, sub + 2).unwrap_or(0))..).unwrap_or(&[])) else { continue; };
            match format {
                1 => { let delta = i32::from(u16_at(gsub, sub + 4).unwrap_or(0) as i16); for glyph in glyphs { result.push((glyph, glyph.wrapping_add(delta as u16))); } }
                2 => { let count = glyphs.len().min(usize::from(u16_at(gsub, sub + 4).unwrap_or(0))); for (glyph, replacement) in glyphs.into_iter().zip((0..count).map(|k| u16_at(gsub, sub + 6 + k * 2).unwrap_or(0))) { result.push((glyph, replacement)); } }
                _ => {}
            }
        }
    }
    result
}

impl Sfnt {
    /// Read the metric tables of face `index`. # C: O(tables + cmap encodings)
    pub(crate) fn parse(bytes: &[u8], index: u32) -> Option<Self> {
        let (os2, hhea, head) = (table(bytes, index, b"OS/2")?, table(bytes, index, b"hhea")?, table(bytes, index, b"head")?);
        let selection = u16_at(os2, OS2_SELECTION)?;
        // The italic style: OS/2 selection, or the head style word when
        // the OS/2 record carries none.
        let italic = if u16_at(os2, OS2_VERSION)? == u16::MAX { u16_at(head, HEAD_MAC_STYLE)? & MAC_STYLE_ITALIC != 0 }
            else { selection & (SELECTION_ITALIC | SELECTION_OBLIQUE) != 0 };
        Some(Self {
            em: i64::from(u16_at(head, HEAD_EM)?), win_ascent: i64::from(u16_at(os2, OS2_WIN_ASCENT)?),
            // Some generators store the descent negative: its magnitude counts.
            win_descent: i16_at(os2, OS2_WIN_DESCENT)?.abs(),
            hhea_ascender: i16_at(hhea, HHEA_ASCENDER)?, hhea_descender: i16_at(hhea, HHEA_DESCENDER)?,
            line_gap: i16_at(hhea, HHEA_LINE_GAP)?, avg_width: i16_at(os2, OS2_AVG_WIDTH)?,
            x_min: i16_at(head, HEAD_X_MIN)?, x_max: i16_at(head, HEAD_X_MAX)?, weight: i64::from(u16_at(os2, OS2_WEIGHT)?),
            first_char: u16_at(os2, OS2_FIRST_CHAR)?, last_char: u16_at(os2, OS2_LAST_CHAR)?,
            symbol: table(bytes, index, b"cmap").is_some_and(has_symbol_cmap), italic,
            vdmx: table(bytes, index, b"VDMX").map(<[u8]>::to_vec), vertical_substitutions: vertical_substitutions(bytes, index),
        })
    }

    pub(crate) fn vertical_glyph(&self, glyph: u16) -> u16 {
        self.vertical_substitutions.iter().find(|(from, _)| *from == glyph).map_or(glyph, |(_, to)| *to)
    }

    /// Ascent and descent the cell is built from: the Windows metrics, or
    /// the horizontal header's when both Windows values are zero. # C: O(1)
    pub(crate) fn cell(&self) -> (i64, i64) {
        if self.win_ascent + self.win_descent == 0 { (self.hhea_ascender, -self.hhea_descender) }
        else { (self.win_ascent, self.win_descent) }
    }

    /// The size a logical height realizes at: the `VDMX` record for it when
    /// the table names one, else the em size whose cell fits a positive
    /// height, or the em size a negative height names. # C: O(VDMX records)
    pub(crate) fn size_for_height(&self, height: i32) -> Size {
        let height = i64::from(height);
        if let Some(size) = self.vdmx_size(height) { return size; }
        let height = if height == 0 { DEFAULT_HEIGHT } else { height };
        if height < 0 { return Size { ppem: if height >= -MAX_PPEM { -height } else { 1 }, vdmx: None }; }
        let (ascent, descent) = self.cell();
        let units = ascent + descent;
        let mut ppem = mul_div(self.em, height, units);
        if ppem > 1 && mul_div(units, ppem, self.em) > height { ppem -= 1; }
        if ppem > MAX_PPEM { ppem = 1; }
        Size { ppem, vdmx: None }
    }

    /// The `VDMX` group for the 1:1 aspect, searched for the record whose
    /// cell matches a positive height (or the last smaller one) or whose em
    /// size equals a negative height. A zero em size means no record
    /// answers. # C: O(records)
    fn vdmx_size(&self, height: i64) -> Option<Size> {
        let vdmx = self.vdmx.as_deref()?;
        let ratios = u16_at(vdmx, 4)? as usize;
        let mut group = None;
        for index in 0..ratios {
            let at = 6 + index * 4;
            let (charset, x, y_start, y_end) = (*vdmx.get(at)?, *vdmx.get(at + 1)?, *vdmx.get(at + 2)?, *vdmx.get(at + 3)?);
            if charset == 0 { continue; }
            if (x == 0 && y_start == 0 && y_end == 0) || (x == 1 && y_start <= 1 && y_end >= 1) {
                group = Some(u16_at(vdmx, 6 + ratios * 4 + index * 2)? as usize);
                break;
            }
        }
        let group = group?;
        let records = u16_at(vdmx, group)? as usize;
        let (start, end) = (i64::from(*vdmx.get(group + 2)?), i64::from(*vdmx.get(group + 3)?));
        let record = |index: usize| -> Option<(i64, i64, i64)> {
            let at = group + 4 + index * 6;
            Some((i64::from(u16_at(vdmx, at)?), i16_at(vdmx, at + 2)?, i16_at(vdmx, at + 4)?))
        };
        if height > 0 {
            for index in 0..records {
                let (ppem, y_max, y_min) = record(index)?;
                if y_max - y_min == height { return (y_max != 0).then_some(Size { ppem, vdmx: Some((y_max, y_min)) }); }
                if y_max - y_min > height {
                    let (ppem, y_max, y_min) = record(index.checked_sub(1)?)?;
                    return (y_max != 0).then_some(Size { ppem, vdmx: Some((y_max, y_min)) });
                }
            }
            None
        } else {
            let ppem = -height;
            if ppem < start || ppem > end { return None; }
            for index in 0..records {
                let (pel, y_max, y_min) = record(index)?;
                if pel > ppem { return None; }
                if pel == ppem { return Some(Size { ppem, vdmx: (y_max != 0).then_some((y_max, y_min)) }); }
            }
            Some(Size { ppem, vdmx: None })
        }
    }
}

/// `a * b / c` rounded half away from zero on magnitudes, the sign the
/// product of the three signs. # C: O(1)
pub(crate) fn mul_div(a: i64, b: i64, c: i64) -> i64 {
    let negative = (a < 0) ^ (b < 0) ^ (c < 0);
    let (a, b, c) = (a.abs(), b.abs(), c.abs());
    let d = if c > 0 { (a * b + (c >> 1)) / c } else { i64::from(i32::MAX) };
    if negative { -d } else { d }
}

/// `a * b` in 16.16 fixed point, rounded to nearest with ties away from
/// zero. # C: O(1)
pub(crate) fn mul_fix(a: i64, b: i64) -> i64 {
    let product = a * b;
    (product + 0x8000 + (product >> 63)) >> 16
}

#[cfg(test)]
#[path = "tests/sfnt.rs"]
mod tests;
