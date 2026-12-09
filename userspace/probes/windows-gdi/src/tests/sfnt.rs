//! Outline TEXTMETRICW against the reference's numbers for the shipped
//! faces. Expected rows were measured on the host reference (the pinned
//! build the winetest baseline runs) with `tools/winetest/probes/font_metrics.c`
//! over the same font files (the Wine-built Tahoma, the Fedora Liberation
//! packages).
use super::*;
use crate::{OutlineFace, RasterFont, Simulations};
use std::path::PathBuf;

/// Shipped Wine fonts: `OXIDE_WINE_FONTS`, else the main checkout's Wine
/// build (a linked worktree resolves its main checkout through `.git`).
fn wine_fonts() -> PathBuf {
    if let Some(dir) = std::env::var_os("OXIDE_WINE_FONTS") { return dir.into(); }
    let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    if let Ok(link) = std::fs::read_to_string(root.join(".git")) {
        // `gitdir: <main>/.git/worktrees/<name>`
        let dir = PathBuf::from(link.trim().trim_start_matches("gitdir:").trim());
        root = dir.join("../../..");
    }
    root.join("target/artifacts/wine/x86_64-release/fonts")
}

fn face(path: PathBuf) -> OutlineFace {
    let bytes = std::fs::read(&path).unwrap_or_else(|_| panic!("shipped font missing: {}", path.display()));
    OutlineFace::parse(&bytes, 0).unwrap()
}

fn tahoma(file: &str) -> OutlineFace { face(wine_fonts().join(file)) }
fn liberation(family: &str, file: &str) -> OutlineFace { face(PathBuf::from(format!("/usr/share/fonts/liberation-{family}-fonts/{file}"))) }

fn field(tm: &[u8; 60], index: usize) -> i32 { i32::from_le_bytes(tm[index * 4..index * 4 + 4].try_into().unwrap()) }
fn char_field(tm: &[u8; 60], index: usize) -> u16 { u16::from_le_bytes(tm[44 + index * 2..46 + index * 2].try_into().unwrap()) }

/// height, simulated italic, [tmHeight, tmAscent, tmDescent,
/// tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth,
/// tmWeight], [first, last, default, break], tmItalic.
type Row = (i32, bool, [i32; 8], [u16; 4], u8);

fn check(name: &str, face: &OutlineFace, rows: &[Row]) {
    for (height, italic, fields, chars, slant) in rows {
        let font = RasterFont::from_outline_height(face, *height).unwrap()
            .with_simulations(Simulations { bold: false, italic: *italic });
        let tm = font.text_metrics_w().unwrap();
        let got: Vec<i32> = (0..8).map(|i| field(&tm, i)).collect();
        assert_eq!(got, fields, "{name} {height}: tmHeight..tmWeight");
        let got: Vec<u16> = (0..4).map(|i| char_field(&tm, i)).collect();
        assert_eq!(got, chars, "{name} {height}: first/last/default/break");
        assert_eq!(tm[52], *slant, "{name} {height}: tmItalic");
    }
}

const TAHOMA_CHARS: [u16; 4] = [0x0020, 0xfefc, 0x001f, 0x0020];
const LIBERATION_CHARS: [u16; 4] = [0x0020, 0xfffc, 0x001f, 0x0020];
const MONO_CHARS: [u16; 4] = [0x0020, 0xfe23, 0x001f, 0x0020];

/// Tahoma carries a `VDMX` table: its cells come from the device metrics
/// record, not from the scaled Windows ascent.
#[test]
fn tahoma_text_metrics_match_the_reference() {
    let rows: &[Row] = &[
        (12, false, [12, 10, 2, 2, 0, 4, 14, 400], TAHOMA_CHARS, 0),
        (-12, false, [14, 12, 2, 2, 0, 5, 17, 400], TAHOMA_CHARS, 0),
        (13, false, [13, 11, 2, 2, 0, 5, 16, 400], TAHOMA_CHARS, 0),
        (-13, false, [16, 13, 3, 3, 0, 6, 19, 400], TAHOMA_CHARS, 0),
        (16, false, [16, 13, 3, 3, 0, 6, 19, 400], TAHOMA_CHARS, 0),
        (-16, false, [19, 16, 3, 3, 0, 7, 23, 400], TAHOMA_CHARS, 0),
        (20, false, [19, 16, 3, 3, 0, 7, 23, 400], TAHOMA_CHARS, 0),
        (-20, false, [24, 20, 4, 4, 0, 9, 29, 400], TAHOMA_CHARS, 0),
        (24, false, [24, 20, 4, 4, 0, 9, 29, 400], TAHOMA_CHARS, 0),
        (-24, false, [29, 24, 5, 5, 0, 11, 35, 400], TAHOMA_CHARS, 0),
        (0, false, [16, 13, 3, 3, 0, 6, 19, 400], TAHOMA_CHARS, 0),
        (32, false, [31, 26, 5, 5, 0, 12, 38, 400], TAHOMA_CHARS, 0),
        (-32, false, [39, 32, 7, 7, 0, 14, 46, 400], TAHOMA_CHARS, 0),
        (48, false, [48, 40, 8, 8, 0, 18, 58, 400], TAHOMA_CHARS, 0),
        (-48, false, [58, 48, 10, 10, 0, 21, 69, 400], TAHOMA_CHARS, 0),
        // No Tahoma italic face: the slant is synthesized.
        (-13, true, [16, 13, 3, 3, 0, 6, 19, 400], TAHOMA_CHARS, 255),
    ];
    check("Tahoma", &tahoma("tahoma.ttf"), rows);
    check("Tahoma Bold", &tahoma("tahomabd.ttf"), &[(20, false, [19, 16, 3, 3, 0, 8, 25, 700], TAHOMA_CHARS, 0)]);
}

#[test]
fn liberation_text_metrics_match_the_reference() {
    let sans: &[Row] = &[
        (12, false, [12, 10, 2, 1, 0, 6, 20, 400], LIBERATION_CHARS, 0),
        (-12, false, [14, 11, 3, 1, 0, 7, 22, 400], LIBERATION_CHARS, 0),
        (13, false, [14, 11, 3, 1, 0, 7, 22, 400], LIBERATION_CHARS, 0),
        (-13, false, [15, 12, 3, 2, 0, 8, 24, 400], LIBERATION_CHARS, 0),
        (16, false, [16, 13, 3, 2, 0, 8, 26, 400], LIBERATION_CHARS, 0),
        (-16, false, [17, 14, 3, 2, 1, 9, 30, 400], LIBERATION_CHARS, 0),
        (20, false, [20, 16, 4, 2, 1, 10, 33, 400], LIBERATION_CHARS, 0),
        (-20, false, [22, 18, 4, 2, 1, 12, 37, 400], LIBERATION_CHARS, 0),
        (24, false, [23, 19, 4, 2, 1, 12, 39, 400], LIBERATION_CHARS, 0),
        (-24, false, [27, 22, 5, 3, 1, 14, 44, 400], LIBERATION_CHARS, 0),
        (0, false, [16, 13, 3, 2, 0, 8, 26, 400], LIBERATION_CHARS, 0),
        (32, false, [32, 26, 6, 3, 1, 17, 54, 400], LIBERATION_CHARS, 0),
        (-32, false, [36, 29, 7, 4, 1, 19, 59, 400], LIBERATION_CHARS, 0),
        (48, false, [48, 39, 9, 5, 1, 25, 79, 400], LIBERATION_CHARS, 0),
        (-48, false, [53, 43, 10, 6, 2, 28, 89, 400], LIBERATION_CHARS, 0),
    ];
    check("Liberation Sans", &liberation("sans", "LiberationSans-Regular.ttf"), sans);
    check("Liberation Sans Bold Italic", &liberation("sans", "LiberationSans-BoldItalic.ttf"),
        &[(20, false, [20, 16, 4, 2, 1, 11, 33, 700], LIBERATION_CHARS, 255)]);
    let serif: &[Row] = &[
        (12, false, [12, 10, 2, 1, 0, 6, 20, 400], LIBERATION_CHARS, 0),
        (-12, false, [14, 11, 3, 1, 1, 7, 22, 400], LIBERATION_CHARS, 0),
        (13, false, [14, 11, 3, 1, 1, 7, 22, 400], LIBERATION_CHARS, 0),
        (-13, false, [15, 12, 3, 1, 1, 7, 24, 400], LIBERATION_CHARS, 0),
        (16, false, [15, 12, 3, 2, 1, 8, 26, 400], LIBERATION_CHARS, 0),
        (-16, false, [17, 14, 3, 2, 1, 9, 29, 400], LIBERATION_CHARS, 0),
        (20, false, [20, 16, 4, 2, 1, 10, 33, 400], LIBERATION_CHARS, 0),
        (-20, false, [22, 18, 4, 2, 1, 11, 36, 400], LIBERATION_CHARS, 0),
        (24, false, [25, 20, 5, 2, 1, 12, 40, 400], LIBERATION_CHARS, 0),
        (-24, false, [26, 21, 5, 3, 1, 13, 44, 400], LIBERATION_CHARS, 0),
        (0, false, [15, 12, 3, 2, 1, 8, 26, 400], LIBERATION_CHARS, 0),
        (32, false, [32, 26, 6, 3, 1, 16, 53, 400], LIBERATION_CHARS, 0),
        (-32, false, [36, 29, 7, 3, 1, 18, 58, 400], LIBERATION_CHARS, 0),
        (48, false, [47, 38, 9, 5, 2, 24, 78, 400], LIBERATION_CHARS, 0),
        (-48, false, [53, 43, 10, 5, 2, 26, 87, 400], LIBERATION_CHARS, 0),
    ];
    check("Liberation Serif", &liberation("serif", "LiberationSerif-Regular.ttf"), serif);
    let mono: &[Row] = &[
        (12, false, [12, 9, 3, 1, 0, 7, 13, 400], MONO_CHARS, 0),
        (-12, false, [14, 10, 4, 2, 0, 7, 15, 400], MONO_CHARS, 0),
        (13, false, [12, 9, 3, 1, 0, 7, 13, 400], MONO_CHARS, 0),
        (-13, false, [15, 11, 4, 2, 0, 8, 16, 400], MONO_CHARS, 0),
        (16, false, [16, 12, 4, 2, 0, 8, 17, 400], MONO_CHARS, 0),
        (-16, false, [18, 13, 5, 2, 0, 10, 20, 400], MONO_CHARS, 0),
        (20, false, [20, 15, 5, 2, 0, 11, 22, 400], MONO_CHARS, 0),
        (-20, false, [23, 17, 6, 3, 0, 12, 24, 400], MONO_CHARS, 0),
        (24, false, [23, 17, 6, 3, 0, 13, 26, 400], MONO_CHARS, 0),
        (-24, false, [27, 20, 7, 3, 0, 14, 29, 400], MONO_CHARS, 0),
        (0, false, [16, 12, 4, 2, 0, 8, 17, 400], MONO_CHARS, 0),
        (32, false, [31, 23, 8, 4, 0, 17, 34, 400], MONO_CHARS, 0),
        (-32, false, [37, 27, 10, 4, 0, 19, 39, 400], MONO_CHARS, 0),
        (48, false, [48, 35, 13, 6, 0, 25, 51, 400], MONO_CHARS, 0),
        (-48, false, [54, 40, 14, 6, 0, 29, 59, 400], MONO_CHARS, 0),
    ];
    check("Liberation Mono", &liberation("mono", "LiberationMono-Regular.ttf"), mono);
}

/// A synthesized bold reports the bold weight and widens both widths by
/// one before any logical width scales them (the host's bold simulation of
/// a single-weight face: average and maximum each one wider, weight 700).
#[test]
fn synthesized_bold_widens_the_widths_by_one() {
    let face = tahoma("tahoma.ttf");
    let regular = RasterFont::from_outline_height(&face, 20).unwrap().text_metrics_w().unwrap();
    let bold = RasterFont::from_outline_height(&face, 20).unwrap()
        .with_simulations(Simulations { bold: true, italic: false }).text_metrics_w().unwrap();
    assert_eq!((field(&bold, 5), field(&bold, 6), field(&bold, 7)), (field(&regular, 5) + 1, field(&regular, 6) + 1, 700));
    assert_eq!(field(&bold, 0), field(&regular, 0));
}

#[test]
fn fixed_point_scaling_rounds_half_away_from_zero() {
    assert_eq!(mul_fix(3, FIXED_ONE / 2), 2);
    assert_eq!(mul_fix(-3, FIXED_ONE / 2), -2);
    assert_eq!(mul_fix(2, FIXED_ONE / 2), 1);
    assert_eq!(mul_div(7, 1, 2), 4);
    assert_eq!(mul_div(-7, 1, 2), -4);
    assert_eq!(mul_div(1, 1, 0), i64::from(i32::MAX));
}

/// A face with only `head`, `OS/2` and `hhea`: em 1000, Windows ascent 900
/// and descent 300, horizontal header 900/-300.
fn fixture() -> Vec<u8> {
    let tables: [(&[u8; 4], usize); 3] = [(b"head", 54), (b"OS/2", 78), (b"hhea", 36)];
    let mut bytes = vec![0u8; 12 + tables.len() * 16];
    bytes[4..6].copy_from_slice(&(tables.len() as u16).to_be_bytes());
    for (index, (tag, len)) in tables.iter().enumerate() {
        let offset = bytes.len();
        let entry = 12 + index * 16;
        bytes[entry..entry + 4].copy_from_slice(*tag);
        bytes[entry + 8..entry + 12].copy_from_slice(&(offset as u32).to_be_bytes());
        bytes[entry + 12..entry + 16].copy_from_slice(&(*len as u32).to_be_bytes());
        bytes.resize(offset + len, 0);
    }
    let (head, os2, hhea) = (12 + 48, 12 + 48 + 54, 12 + 48 + 54 + 78);
    bytes[head + 18..head + 20].copy_from_slice(&1000u16.to_be_bytes());
    bytes[os2 + 74..os2 + 76].copy_from_slice(&900u16.to_be_bytes());
    bytes[os2 + 76..os2 + 78].copy_from_slice(&300u16.to_be_bytes());
    bytes[hhea + 4..hhea + 6].copy_from_slice(&900i16.to_be_bytes());
    bytes[hhea + 6..hhea + 8].copy_from_slice(&(-300i16).to_be_bytes());
    bytes
}

/// A positive height is a cell: the largest em size whose cell fits; zero
/// stands for 16; a negative height is the em size itself.
#[test]
fn cell_heights_select_the_em_size_that_fits() {
    let sfnt = Sfnt::parse(&fixture(), 0).unwrap();
    let ppem = |height| sfnt.size_for_height(height).ppem;
    assert_eq!((ppem(16), ppem(0), ppem(-16), ppem(10)), (13, 13, 16, 8));
    assert_eq!(sfnt.size_for_height(16).vdmx, None);
}

/// A negatively stored Windows descent counts by its magnitude; with both
/// Windows values zero the horizontal header's cell is used; a truncated
/// table is no face.
#[test]
fn signed_descent_zero_windows_cell_and_truncation() {
    let mut bytes = fixture();
    let os2 = 12 + 48 + 54;
    bytes[os2 + 76..os2 + 78].copy_from_slice(&(-300i16).to_be_bytes());
    assert_eq!(Sfnt::parse(&bytes, 0).unwrap().size_for_height(16).ppem, 13);
    bytes[os2 + 74..os2 + 78].fill(0);
    let sfnt = Sfnt::parse(&bytes, 0).unwrap();
    assert_eq!((sfnt.cell(), sfnt.size_for_height(16).ppem), ((900, 300), 13));
    for end in 0..bytes.len() - 1 { assert!(Sfnt::parse(&bytes[..end], 0).is_none(), "truncated at {end}"); }
}

/// The fixture with a `VDMX` table: one 1:1 ratio for a non-zero charset,
/// em sizes 10..12 with cells 12, 13 and 14.
fn with_vdmx() -> Vec<u8> {
    let mut vdmx = Vec::new();
    for word in [0u16, 1, 1] { vdmx.extend_from_slice(&word.to_be_bytes()); }
    vdmx.extend_from_slice(&[1, 1, 1, 1]);
    vdmx.extend_from_slice(&12u16.to_be_bytes());
    vdmx.extend_from_slice(&3u16.to_be_bytes());
    vdmx.extend_from_slice(&[10, 12]);
    for (pel, y_max, y_min) in [(10u16, 9i16, -3i16), (11, 10, -3), (12, 11, -3)] {
        vdmx.extend_from_slice(&pel.to_be_bytes()); vdmx.extend_from_slice(&y_max.to_be_bytes()); vdmx.extend_from_slice(&y_min.to_be_bytes());
    }
    let mut bytes = fixture();
    // Append a fourth directory entry by rebuilding the directory in front.
    let tables = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let mut out = bytes[..12 + tables * 16].to_vec();
    out[4..6].copy_from_slice(&((tables + 1) as u16).to_be_bytes());
    let shift = 16u32;
    for index in 0..tables {
        let at = 12 + index * 16 + 8;
        let offset = u32::from_be_bytes(out[at..at + 4].try_into().unwrap()) + shift;
        out[at..at + 4].copy_from_slice(&offset.to_be_bytes());
    }
    let body = bytes.split_off(12 + tables * 16);
    let vdmx_offset = (out.len() + 16 + body.len()) as u32;
    out.extend_from_slice(b"VDMX"); out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&vdmx_offset.to_be_bytes()); out.extend_from_slice(&(vdmx.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&vdmx);
    out
}

/// A positive height takes the record whose cell equals it, else the one
/// before the first larger cell; a negative height takes the record for
/// that em size inside the group's range. The record's extents are the
/// realization's ascent and descent.
#[test]
fn vdmx_records_choose_the_size_and_its_extents() {
    let sfnt = Sfnt::parse(&with_vdmx(), 0).unwrap();
    assert_eq!(sfnt.size_for_height(13), Size { ppem: 11, vdmx: Some((10, -3)) });
    assert_eq!(sfnt.size_for_height(-12), Size { ppem: 12, vdmx: Some((11, -3)) });
    // Past the last cell, below the first, or outside the em range: linear scaling.
    assert_eq!(sfnt.size_for_height(15).vdmx, None);
    assert_eq!(sfnt.size_for_height(11), Size { ppem: 9, vdmx: None });
    assert_eq!(sfnt.size_for_height(-13), Size { ppem: 13, vdmx: None });
}

/// A logical width scales advances by its ratio to the face's average
/// width, each glyph advancing whole pixels: the host's extents for these
/// runs (`ext` lines of the probe).
#[test]
fn logical_width_extents_match_the_reference() {
    let mono = liberation("mono", "LiberationMono-Bold.ttf");
    for (face, height, width, text, average, maximum, extent) in [
        (&mono, 16, 0, "Stock System", 8, 17, 96), (&mono, 16, 7, "Stock System", 7, 15, 84),
        (&mono, 16, 20, "M", 20, 43, 20)] {
        let font = RasterFont::from_outline_height(face, height).unwrap().with_logical_width(width).unwrap();
        let tm = font.text_metrics_w().unwrap();
        let units: Vec<u16> = text.encode_utf16().collect();
        let measured = font.measure_utf16(&units, -1).unwrap();
        assert_eq!((field(&tm, 5), field(&tm, 6), measured.width, measured.height), (average, maximum, extent, field(&tm, 0)),
            "{text} at {height}/{width}");
    }
}

/// Glyph ABC widths of the Liberation faces equal the reference's at a cell
/// and an em height (`abc` lines of the probe).
#[test]
fn liberation_abc_widths_match_the_reference() {
    let rows: [(&str, &str, i32, [[i32; 3]; 4]); 6] = [
        ("sans", "LiberationSans-Regular.ttf", 20, [[0, 11, -1], [1, 2, 1], [0, 17, 0], [0, 6, -1]]),
        ("sans", "LiberationSans-Regular.ttf", -48, [[2, 25, 0], [3, 5, 3], [0, 46, -1], [0, 14, -1]]),
        ("serif", "LiberationSerif-Regular.ttf", 20, [[0, 8, 0], [0, 5, 0], [0, 17, 0], [0, 6, 0]]),
        ("serif", "LiberationSerif-Regular.ttf", -48, [[1, 20, 0], [1, 12, 0], [0, 46, -1], [1, 15, 0]]),
        ("mono", "LiberationMono-Regular.ttf", 20, [[1, 10, 0], [1, 9, 1], [0, 11, 0], [1, 9, 1]]),
        ("mono", "LiberationMono-Regular.ttf", -48, [[3, 25, 1], [3, 24, 2], [0, 29, 0], [3, 23, 3]]),
    ];
    for (family, file, height, expected) in rows {
        let font = RasterFont::from_outline_height(&liberation(family, file), height).unwrap();
        for (character, abc) in "aiWf".chars().zip(expected) {
            assert_eq!(font.glyph_abc(font.glyph_for(character as u32)).unwrap(), abc, "{file} {height} {character}");
        }
    }
}
