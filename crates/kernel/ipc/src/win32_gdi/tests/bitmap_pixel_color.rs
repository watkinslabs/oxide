//! Colour resolution onto a destination and the monochrome rules.
use super::*;
use crate::win32_gdi::{DibHeader, GdiManager, SharedDcColors, TextAttribute, DIB_RGB_COLORS, PALETTE_VERSION, PaletteEntry,
    SRCCOPY, PATCOPY};

const BLACK: u32 = 0;
const WHITE: u32 = 0x00ff_ffff;
const MONO: [Rgb; 2] = [Rgb { red: 0, green: 0, blue: 0 }, Rgb { red: 0xff, green: 0xff, blue: 0xff }];
const PATTERN_ROWS: [u8; 16] = [0x55, 0x55, 0xaa, 0xaa, 0x55, 0x55, 0xaa, 0xaa, 0x55, 0x55, 0xaa, 0xaa, 0x55, 0x55, 0xaa, 0xaa];

/// Nearest of black and white by squared distance, as the conformance suite computes it.
fn nearest(r: u32, g: u32, b: u32) -> u32 {
    if r * r + g * g + b * b < (255 - r) * (255 - r) + (255 - g) * (255 - g) + (255 - b) * (255 - b) { BLACK } else { WHITE }
}

fn xrgb(r: u32, g: u32, b: u32) -> u32 { (r << 16) | (g << 8) | b }

/// A pen drawn on a monochrome bitmap is black exactly when, with a black
/// text colour or a white background, it is neither white nor the
/// background; otherwise exactly when it is black or the background.
fn black_pen(text: u32, background: u32, color: u32) -> bool {
    if text == BLACK || background == WHITE { color != WHITE && color != background } else { color == BLACK || color == background }
}

fn mono_dc(gdi: &mut GdiManager) -> (u32, u32) {
    let dc = gdi.create_dc(1, 1).unwrap();
    let bitmap = gdi.create_bitmap(16, 16, 1, 1, None).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    (dc, bitmap)
}

fn first_word(gdi: &GdiManager, bitmap: u32) -> [u8; 2] {
    let mut bits = [0u8; 32];
    gdi.get_bitmap_bits(bitmap, 32, &mut bits).unwrap();
    [bits[0], bits[1]]
}

fn mono_section(gdi: &mut GdiManager, table: [Rgb; 2]) -> u32 {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&16i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&(-8i32).to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&1u16.to_le_bytes());
    let header = DibHeader::parse(&bytes).unwrap();
    let section = gdi.create_dib_section(header, DIB_RGB_COLORS, &table, [0; 3]).unwrap();
    gdi.put_dib_rows(section, &header, &table, [0; 3], &[0x55; 32], 0, 8).unwrap();
    section
}

#[test]
fn the_foreground_rule_keeps_exact_entries_and_opposes_the_background() {
    for (text, background) in [(BLACK, WHITE), (WHITE, BLACK), (xrgb(0x30, 0x40, 0x50), xrgb(0x60, 0x70, 0x80)),
        (xrgb(0xa0, 0xa0, 0xa0), xrgb(0x20, 0x30, 0x10)), (BLACK, xrgb(0x80, 0x80, 0x80))] {
        for r in (0..256).step_by(51) { for g in (0..256).step_by(51) { for b in (0..256).step_by(51) {
            let color = xrgb(r, g, b);
            let index = mono_foreground_index(&MONO, color, background);
            assert_eq!(index == 0, black_pen(text, background, color), "{color:06x} bg {background:06x}");
        } } }
    }
}

#[test]
fn set_get_and_nearest_answer_the_nearest_of_black_and_white() {
    let mut gdi = GdiManager::new();
    let (dc, _) = mono_dc(&mut gdi);
    for (r, g, b) in [(0, 0, 0x0f), (0, 0x87, 0xff), (0x96, 0x96, 0x96), (0x78, 0x78, 0x78), (0xff, 0, 0)] {
        let colorref = r | (g << 8) | (b << 16);
        let want = nearest(r, g, b);
        assert_eq!(gdi.set_pixel(dc, 0, 0, colorref), Ok(want));
        assert_eq!(gdi.get_pixel(dc, 0, 0), Ok(want));
        assert_eq!(gdi.nearest_color(dc, colorref, false), Ok(want));
    }
}

#[test]
fn palette_and_dib_indices_resolve_against_the_context() {
    let mut gdi = GdiManager::new();
    let (dc, _) = mono_dc(&mut gdi);
    let entry = |red, green, blue| PaletteEntry { red, green, blue, flags: 0 };
    let palette = gdi.create_palette(PALETTE_VERSION, &[entry(0x10, 0x10, 0x10), entry(0xf0, 0xe0, 0xd0)]).unwrap();
    gdi.select_palette(dc, palette, false).unwrap();
    assert_eq!(gdi.nearest_color(dc, 0x0100_0001, false), Ok(WHITE));
    // An index past the palette takes entry 0.
    assert_eq!(gdi.set_pixel(dc, 0, 0, 0x0100_0009), Ok(BLACK));
    assert_eq!(gdi.set_pixel(dc, 0, 0, 0x10ff_0001), Ok(WHITE));
    assert_eq!(gdi.get_pixel(dc, 0, 0), Ok(WHITE));
    // A raw index the depth cannot store is index 0.
    assert_eq!(gdi.set_pixel(dc, 0, 0, 0x10ff_0002), Ok(BLACK));
    assert_eq!(gdi.nearest_color(dc, 0x10ff_0001, false), Ok(WHITE));
}

#[test]
fn a_pen_on_a_monochrome_bitmap_follows_the_foreground_rule() {
    for (text, background) in [(BLACK, WHITE), (WHITE, BLACK), (xrgb(0xa0, 0xa0, 0xa0), xrgb(0x20, 0x30, 0x10))] {
        for color in [BLACK, WHITE, xrgb(0, 0x87, 0xff), xrgb(0x20, 0x30, 0x10), xrgb(0xf0, 0xf0, 0xf0)] {
            let mut gdi = GdiManager::new();
            let (dc, bitmap) = mono_dc(&mut gdi);
            gdi.set_text_attribute(dc, TextAttribute::Foreground, colorref_xrgb(text)).unwrap();
            gdi.set_text_attribute(dc, TextAttribute::Background, colorref_xrgb(background)).unwrap();
            let pen = gdi.create_pen(0, 1, color).unwrap();
            gdi.select_pen(dc, pen).unwrap();
            gdi.pen_line_to(dc, (16, 0), None).unwrap();
            let want = if black_pen(text, background, color) { [0, 0] } else { [0xff, 0xff] };
            assert_eq!(first_word(&gdi, bitmap), want, "pen {color:06x} text {text:06x} bg {background:06x}");
        }
    }
}

#[test]
fn a_monochrome_pattern_copies_its_bits_into_a_table_less_monochrome_bitmap() {
    let mut gdi = GdiManager::new();
    let (dc, bitmap) = mono_dc(&mut gdi);
    let pattern = gdi.create_bitmap(16, 8, 1, 1, Some(&PATTERN_ROWS)).unwrap();
    let brush = gdi.create_pattern_brush(pattern).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    let colors = SharedDcColors { brush: 0, text: WHITE, background: BLACK, background_mode: 2, brush_origin: (0, 0) };
    gdi.pat_blt_shared_colors(dc, 0, 0, 16, 16, PATCOPY, colors).unwrap();
    assert_eq!(first_word(&gdi, bitmap), [0x55, 0x55]);
}

#[test]
fn a_monochrome_section_keys_on_the_source_background_index() {
    let section_table = |a: u32, b: u32| [Rgb::from_xrgb(a), Rgb::from_xrgb(b)];
    for (table, background, want) in [
        (section_table(0xffff_f0, 0x20_0000), BLACK, [0x55, 0x55]),
        (section_table(0x00_0010, 0xff_f0ff), BLACK, [0xaa, 0xaa]),
        (section_table(0x00_0010, 0xff_f0ff), xrgb(240, 240, 240), [0x55, 0x55]),
        (section_table(0x00_0010, 0xff_f0ff), xrgb(10, 10, 10), [0xaa, 0xaa]),
    ] {
        let mut gdi = GdiManager::new();
        let (dc, bitmap) = mono_dc(&mut gdi);
        let section = mono_section(&mut gdi, table);
        let mem = gdi.create_dc(1, 1).unwrap();
        gdi.select_bitmap(mem, section).unwrap();
        let colors = SharedDcColors { brush: 0, text: BLACK, background: WHITE, background_mode: 2, brush_origin: (0, 0) };
        gdi.bit_blt(dc, 0, 0, 16, 8, mem, 0, 0, SRCCOPY, colors, background).unwrap();
        assert_eq!(first_word(&gdi, bitmap), want, "background {background:06x}");
    }
}

/// A PALETTEINDEX background stays a palette index and resolves through the
/// context's palette when the pen is drawn: default-palette entry 9 is nearest
/// white, so a blue pen takes the opposite entry, black.
#[test]
fn a_palette_index_background_resolves_through_the_context_palette() {
    let mut gdi = GdiManager::new();
    let (dc, bitmap) = mono_dc(&mut gdi);
    assert_eq!(gdi.dc_rgb(dc, 0x0100_0009) & 0x0080_8080, 0x0080_8080, "entry 9 is light");
    gdi.set_text_attribute(dc, TextAttribute::Background, 0x0100_0009).unwrap();
    let pen = gdi.create_pen(0, 1, xrgb(0, 0, 0xff)).unwrap();
    gdi.select_pen(dc, pen).unwrap();
    gdi.pen_line_to(dc, (16, 0), None).unwrap();
    assert_eq!(first_word(&gdi, bitmap), [0, 0]);
    // A DIBINDEX names the destination's own table entry.
    assert_eq!(gdi.dc_rgb(dc, 0x10ff_0001), WHITE);
    assert_eq!(gdi.dc_rgb(dc, 0x0056_3412), xrgb(0x12, 0x34, 0x56));
}

#[test]
fn selected_brush_tracks_palette_changes_without_recreation() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 1).unwrap();
    let brush = gdi.create_solid_brush_colorref(0x0100_0001).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    for (x, red) in [(0, 17), (1, 52)] {
        let entry = PaletteEntry { red, green: 37, blue: 61, flags: 0 };
        let palette = gdi.create_palette(PALETTE_VERSION, &[entry, entry]).unwrap();
        gdi.select_palette(dc, palette, false).unwrap();
        gdi.pat_blt(dc, x, 0, 1, 1, PATCOPY).unwrap();
    }
    assert_eq!(gdi.pixels(dc).unwrap(), &[0x11253d, 0x34253d]);
    assert_eq!(gdi.log_brush(brush).unwrap().color, 0x0100_0001);
}

#[test]
fn a_dib_index_preserves_duplicate_table_entries() {
    let mut gdi = GdiManager::new();
    let bitmap = mono_section(&mut gdi, [MONO[0], MONO[0]]);
    let dc = gdi.create_dc(1, 1).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    let brush = gdi.create_solid_brush_colorref(0x10ff_0001).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    gdi.pat_blt(dc, 0, 0, 1, 1, PATCOPY).unwrap();
    let mut bits = [0; 16];
    gdi.get_bitmap_bits(gdi.dc_bitmap(dc).unwrap(), 16, &mut bits).unwrap();
    assert_eq!(bits[0] & 0x80, 0x80);
}

#[test]
fn a_pen_keeps_the_index_and_follows_palette_entry_mutation() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(4, 1).unwrap();
    let entry = |red| PaletteEntry { red, green: 25, blue: 9, flags: 0 };
    let palette = gdi.create_palette(PALETTE_VERSION, &[entry(0), entry(1)]).unwrap();
    gdi.select_palette(dc, palette, false).unwrap();
    let pen = gdi.create_pen_colorref(0, 1, 0x0100_0001).unwrap();
    gdi.select_pen(dc, pen).unwrap();
    gdi.pen_line_to(dc, (2, 0), None).unwrap();
    gdi.set_palette_entries(palette, 1, 1, &[entry(2)]);
    gdi.pen_line_to(dc, (4, 0), None).unwrap();
    assert_eq!(gdi.pixels(dc).unwrap(), &[0x011909, 0x011909, 0x021909, 0x021909]);
    assert_eq!(gdi.pen_log(pen).unwrap().color, 0x0100_0001);
}

#[test]
fn surface_flood_compares_stored_pixels_and_stops_at_the_clipped_gap() {
    use crate::win32_gdi::{FLOODFILLSURFACE, Rect};
    let mut gdi = GdiManager::new();
    let bitmap = mono_section(&mut gdi, MONO);
    let dc = gdi.create_dc(1, 1).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    gdi.pat_blt(dc, 0, 0, 16, 8, PATCOPY).unwrap();
    gdi.exclude_clip_rect(dc, Rect { left: 2, top: 0, right: 3, bottom: 8 }).unwrap();
    let brush = gdi.create_solid_brush(BLACK).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    let colors = SharedDcColors { brush: 0, text: 0, background: WHITE, background_mode: 2, brush_origin: (0, 0) };
    gdi.ext_flood_fill(dc, 0, 0, 0xfefefe, FLOODFILLSURFACE, colors).unwrap();
    assert_eq!(gdi.get_pixel(dc, 1, 7), Ok(BLACK));
    assert_eq!(gdi.get_pixel(dc, 3, 7), Ok(WHITE));
    assert!(gdi.ext_flood_fill(dc, 2, 3, WHITE, FLOODFILLSURFACE, colors).is_err());
}

#[test]
fn hatch_foreground_follows_an_edited_palette_entry() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 4).unwrap();
    let entry = |red| PaletteEntry { red, green: 25, blue: 9, flags: 0 };
    let palette = gdi.create_palette(PALETTE_VERSION, &[entry(0), entry(1)]).unwrap();
    gdi.select_palette(dc, palette, false).unwrap();
    let brush = gdi.create_hatch_brush_colorref(0, 0x0100_0001).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    gdi.pat_blt(dc, 0, 3, 1, 1, PATCOPY).unwrap();
    gdi.set_palette_entries(palette, 1, 1, &[entry(2)]);
    gdi.pat_blt(dc, 1, 3, 1, 1, PATCOPY).unwrap();
    assert_eq!(&gdi.pixels(dc).unwrap()[6..], &[0x011909, 0x021909]);
    assert_eq!(gdi.log_brush(brush).unwrap().color, 0x0100_0001);
}
