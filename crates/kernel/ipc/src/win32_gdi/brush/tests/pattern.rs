use super::*;
use crate::win32_gdi::{GdiManager, Rect};

const PATCOPY: u32 = 0x00f0_0021;
const COLORS: SharedDcColors = SharedDcColors { brush: 0, text: 0x0011_2233, background: 0x0044_5566, background_mode: OPAQUE, brush_origin: (0, 0) };
/// Two rows of a 2x2 monochrome checker: 0b10.. then 0b01.., 32-bit aligned.
const CHECKER: [u8; 4] = [0x80, 0x00, 0x40, 0x00];

fn checker(gdi: &mut GdiManager) -> u32 {
    let bitmap = gdi.create_bitmap(2, 2, 1, 1, Some(&CHECKER)).unwrap();
    gdi.create_pattern_brush(bitmap).unwrap()
}

#[test]
fn a_solid_style_fills_every_cell_with_one_color() {
    let fill = fill(BrushStyle::Solid(0x0012_3456), None, COLORS).unwrap();
    assert_eq!(fill.color(0, 0), Some(0x0012_3456));
    assert_eq!(fill.color(-7, 91), Some(0x0012_3456));
}

#[test]
fn a_pattern_tiles_from_the_device_origin_in_both_directions() {
    let mut gdi = GdiManager::new();
    let brush = checker(&mut gdi);
    let fill = fill(BrushStyle::Pattern, gdi.brush_pattern(brush), COLORS).unwrap();
    assert_eq!(fill.color(0, 0), Some(COLORS.background));
    assert_eq!(fill.color(1, 0), Some(COLORS.text));
    assert_eq!(fill.color(0, 1), Some(COLORS.text));
    assert_eq!(fill.color(2, 2), Some(COLORS.background));
    assert_eq!(fill.color(-2, -2), Some(COLORS.background));
    assert_eq!(fill.color(-1, 0), Some(COLORS.text));
}

#[test]
fn an_indexed_pattern_depth_paints_through_its_default_colour_table() {
    let mut gdi = GdiManager::new();
    let bitmap = gdi.create_bitmap(2, 1, 1, 8, Some(&[1, 2])).unwrap();
    let brush = gdi.create_pattern_brush(bitmap).unwrap();
    let dc = gdi.create_dc(2, 1).unwrap();
    gdi.fill_rect(dc, Rect { left: 0, top: 0, right: 2, bottom: 1 }, 0x0000_00ff).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    assert_eq!(gdi.pat_blt(dc, 0, 0, 2, 1, PATCOPY), Ok(()));
    assert_eq!(gdi.pixels(dc).unwrap(), &[0x0080_0000, 0x0000_8000]);
}

#[test]
fn pat_blt_through_a_pattern_brush_paints_the_tiled_cells() {
    let mut gdi = GdiManager::new();
    let brush = checker(&mut gdi);
    let dc = gdi.create_dc(2, 2).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    gdi.pat_blt(dc, 0, 0, 2, 2, PATCOPY).unwrap();
    // A fresh DC's text and background attributes supply the two indices.
    let (text, background) = (gdi.pixels(dc).unwrap()[1], gdi.pixels(dc).unwrap()[0]);
    assert_ne!(text, background);
    assert_eq!(gdi.pixels(dc).unwrap(), &[background, text, text, background]);
}

#[test]
fn a_pattern_and_a_hatch_tile_from_the_brush_origin() {
    let mut gdi = GdiManager::new();
    let brush = checker(&mut gdi);
    let shifted = SharedDcColors { brush_origin: (1, 1), ..COLORS };
    let fill = fill(BrushStyle::Pattern, gdi.brush_pattern(brush), shifted).unwrap();
    // The first cell (background) sits on the origin, not on device (0, 0).
    assert_eq!(fill.color(1, 1), Some(COLORS.background));
    assert_eq!(fill.color(0, 0), Some(COLORS.background));
    assert_eq!(fill.color(1, 0), Some(COLORS.text));
    let hatch = fill_hatch(shifted);
    // A horizontal hatch's line is its fourth row: device row 4 under origin 1.
    assert_eq!(hatch.color(0, 4), Some(0x0000_00ff));
    assert_eq!(hatch.color(0, 3), Some(COLORS.background));
}

fn fill_hatch(colors: SharedDcColors) -> Fill {
    fill(BrushStyle::Hatch { style: HS_HORIZONTAL, color: 0x0000_00ff }, None, colors).unwrap()
}
