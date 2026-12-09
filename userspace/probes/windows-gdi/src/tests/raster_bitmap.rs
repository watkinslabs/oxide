use super::*;
use crate::fnt::{font_resources, BitmapFace};
use crate::{RasterFont, Identity};

fn system() -> Arc<BitmapFace> {
    // Characters ' ' .. '~' at width 7, except 'm' at 11: a proportional face.
    let widths: Vec<u16> = (32u8..=126).map(|c| if c == b'm' { 11 } else { 7 }).collect();
    Arc::new(BitmapFace::parse(&crate::fnt::tests::fnt("System", 16, 13, 3, 700, 32, &widths)).unwrap())
}

fn realize(face: Arc<BitmapFace>, scale_y: i32, fake_bold: bool) -> RasterFont {
    let identity = Identity { charset: face.header.charset, pitch_and_family: face.header.pitch_and_family, ..Identity::default() };
    RasterFont::from_bitmap(face, BitmapScale { scale_y, scale_x: f64::from(scale_y), fake_bold }, Arc::new(CodePage::identity(1252))).with_identity(identity)
}

fn word(bytes: &[u8], at: usize) -> i32 { i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }

#[test]
fn a_bitmap_face_reports_its_header_metrics_and_no_outline_pitch_bits() {
    let tm = realize(system(), 1, false).text_metrics_w(400, 0).unwrap();
    assert_eq!((word(&tm, 0), word(&tm, 4), word(&tm, 8), word(&tm, 12)), (16, 13, 3, 3));
    assert_eq!((word(&tm, 20), word(&tm, 24), word(&tm, 28)), (7, 15, 700), "average, maximum, the record's weight");
    assert_eq!(tm[55], 0x21, "variable pitch (the inverted bit), Swiss, neither vector nor TrueType");
    assert_eq!(u16::from_le_bytes([tm[44], tm[45]]), 32);
}

#[test]
fn a_run_measures_the_sum_of_its_cell_widths_and_draws_one_cell_high() {
    let font = realize(system(), 1, false);
    let text: Vec<u16> = "mama m".encode_utf16().collect();
    let measured = font.measure_utf16(&text, i32::MAX).unwrap();
    assert_eq!((measured.width, measured.height), (11 + 7 + 11 + 7 + 7 + 11, 16));
    assert_eq!(measured.cumulative, [11, 18, 29, 36, 43, 54]);
    let (x, y, tile) = font.rasterize_positioned(&text, None, 0, 0, Some(0x00ff_ffff)).unwrap();
    assert_eq!((x, y, tile.width, tile.height), (0, 0, 54, 16));
    assert_eq!(tile.pixels[0], 0, "each glyph's first column is lit");
    assert_eq!(tile.pixels[1], 0x00ff_ffff);
}

#[test]
fn integer_scale_and_synthesized_bold_scale_rows_and_widen_every_cell() {
    let tm = realize(system(), 2, true).text_metrics_w(700, 0).unwrap();
    assert_eq!((word(&tm, 0), word(&tm, 4), word(&tm, 12)), (32, 26, 6));
    assert_eq!((word(&tm, 20), word(&tm, 24), word(&tm, 32)), (16, 32, 1), "(7 + 1) * 2, (15 + 1) * 2, overhang one pixel at any scale");
    let font = realize(system(), 2, true);
    assert_eq!(font.measure_utf16(&[u16::from(b'a')], i32::MAX).unwrap().width, 15, "7 * 2 plus the bold column");
}

#[test]
fn characters_reach_the_face_through_its_code_page_and_unmapped_ones_draw_the_default() {
    let font = realize(system(), 1, false);
    assert_eq!(font.glyph_for(u32::from(b'A')), u16::from(b'A'), "a bitmap face's glyph index is the character's byte");
    assert_eq!(font.glyph_for(0x4e00), 0, "a character the code page cannot carry");
    assert_eq!(font.glyph_indices(&[0x4e00, u16::from(b'm')], 0, false), [32, u16::from(b'm')], "unmapped: the default character, default + first");
    assert_eq!(font.glyph_indices(&[0x4e00], 0, true), [u16::MAX]);
    assert_eq!(font.measure_glyphs(&[u16::from(b'm'), 5], i32::MAX).unwrap().width, 11 + 7, "an index outside the face draws the default cell");
    assert!(font_resources(b"").is_empty());
}


