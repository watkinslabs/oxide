use super::*;
use crate::win32_gdi::{GdiManager, TextAttribute, BS_SOLID};

const FLAT: u32 = PS_GEOMETRIC | PS_ENDCAP_FLAT;
const RED: u32 = 0xff0000;
const BLUE: u32 = 0x0000ff;

#[test]
fn patterned_strokes_own_the_bits_and_resolve_dc_colors_for_each_run() {
    let mut g = GdiManager::new();
    let dc = g.create_dc(8, 8).unwrap();
    let bitmap = g.create_bitmap(2, 1, 1, 1, Some(&[0x40,0])).unwrap();
    let pen = g.create_ext_pen_logged(FLAT, 2, BS_PATTERN, 0, &[], 0, bitmap as u64).unwrap();
    g.delete_bitmap(bitmap).unwrap();
    g.select_pen(dc, pen).unwrap();
    g.set_text_attribute(dc, TextAttribute::Foreground, 0xff).unwrap();
    g.set_text_attribute(dc, TextAttribute::Background, 0xff0000).unwrap();
    g.pen_polyline(dc, &[(0,2),(8,2)], false, None).unwrap();
    assert_eq!(&g.pixels(dc).unwrap()[8..16], &[RED,BLUE,RED,BLUE,RED,BLUE,RED,BLUE]);
    g.set_text_attribute(dc, TextAttribute::Foreground, 0xff00).unwrap();
    g.pen_polyline(dc, &[(0,5),(8,5)], false, None).unwrap();
    assert_eq!(&g.pixels(dc).unwrap()[32..36], &[0x00ff00,BLUE,0x00ff00,BLUE]);
    assert_eq!(g.pen_log(pen).unwrap().hatch, u64::from(bitmap));
}

#[test]
fn missing_pattern_is_rejected_before_publishing_a_pen() {
    let mut g = GdiManager::new();
    assert!(g.create_ext_pen_logged(FLAT, 3, BS_PATTERN, 0, &[], 0, 0xdead).is_err());
    assert!(g.create_ext_pen(FLAT, 3, BS_SOLID, 0, &[]).is_ok());
}

#[test]
fn a_transparent_hatch_preserves_pixels_between_rows() {
    let mut g = GdiManager::new();
    let dc = g.create_dc(8, 8).unwrap();
    let pen = g.create_ext_pen_logged(FLAT, 6, crate::win32_gdi::brush::BS_HATCHED, RED, &[], 0xff, 0).unwrap();
    g.select_pen(dc, pen).unwrap();
    g.set_text_attribute(dc, TextAttribute::BackgroundMode, 1).unwrap();
    g.pen_polyline(dc, &[(0,4),(8,4)], false, None).unwrap();
    assert_eq!(g.get_pixel(dc, 2, 3), Ok(RED));
    assert_eq!(g.get_pixel(dc, 2, 4), Ok(0));
}

#[test]
fn one_pixel_geometric_dashes_keep_their_spacing_and_skip_gaps_in_opaque_mode() {
    let mut g = GdiManager::new();
    let dc = g.create_dc(8, 2).unwrap();
    let bitmap = g.create_bitmap(2, 1, 1, 1, Some(&[0x40,0])).unwrap();
    let pen = g.create_ext_pen_logged(FLAT | 1, 1, BS_PATTERN, 0, &[], 0, bitmap as u64).unwrap();
    g.select_pen(dc, pen).unwrap();
    g.set_text_attribute(dc, TextAttribute::Foreground, 0xff).unwrap();
    g.set_text_attribute(dc, TextAttribute::Background, 0xff0000).unwrap();
    g.set_text_attribute(dc, TextAttribute::BackgroundMode, 2).unwrap();
    g.pen_polyline(dc, &[(0,0),(8,0)], false, None).unwrap();
    assert_eq!(&g.pixels(dc).unwrap()[..8], &[RED,BLUE,RED,0,RED,BLUE,RED,0]);
}

#[test]
fn projected_polyline_uses_the_callers_colors_and_signed_brush_origin() {
    use crate::win32_gdi::{Point, POLY_POLYLINE};
    let mut g = GdiManager::new();
    let dc = g.create_dc(8, 4).unwrap();
    let bitmap = g.create_bitmap(2, 1, 1, 1, Some(&[0x40,0])).unwrap();
    let pen = g.create_ext_pen_logged(FLAT, 2, BS_PATTERN, 0, &[], 0, bitmap as u64).unwrap();
    g.select_pen(dc, pen).unwrap();
    let mut shared = g.pen_raster_state(dc).unwrap();
    shared.text_color = 0xff;
    shared.background = 0xff0000;
    shared.brush_origin = (-3, 1);
    let points = [Point { x: 0, y: 2 }, Point { x: 8, y: 2 }];
    g.poly_poly_draw_with_pen(dc, &points, &[2], POLY_POLYLINE, Some(shared)).unwrap();
    assert_eq!(&g.pixels(dc).unwrap()[8..12], &[BLUE,RED,BLUE,RED]);
    assert_eq!(g.pen_raster_state(dc).unwrap().position, (0,0));
}
