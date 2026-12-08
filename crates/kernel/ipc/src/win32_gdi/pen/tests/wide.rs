//! Wide-pen coverage: bodies, caps, joins, dashes and the stroke plan.
use super::*;
use crate::win32_gdi::{GdiManager, BS_SOLID};

const CLIP: WindowRect = WindowRect { left: -100, top: -100, right: 100, bottom: 100 };
const GEOMETRIC: u32 = PS_GEOMETRIC;

fn stroke(width: i32, join: u32, endcap: u32, dashes: Option<WideDashes>) -> WideStroke {
    WideStroke { width, join, endcap, miter_limit: 10.0, dashes }
}

fn covers(region: &PaintRegion, x: i32, y: i32) -> bool {
    region.rects().iter().any(|rect| x >= rect.left && x < rect.right && y >= rect.top && y < rect.bottom)
}

fn row(region: &PaintRegion, y: i32, from: i32, to: i32) -> alloc::vec::Vec<bool> { (from..to).map(|x| covers(region, x, y)).collect() }

#[test]
fn square_root_matches_exact_squares() {
    for (dx, dy, len) in [(3, 4, 5.0), (5, 12, 13.0), (0, 7, 7.0), (8, 15, 17.0)] { assert_eq!(hypot(dx, dy), len); }
    assert!((sqrt(2.0) - 1.414_213_562_373_095).abs() < 1e-12);
}

#[test]
fn flat_capped_horizontal_run_is_the_width_centred_body_only() {
    let region = wide_lines(stroke(4, PS_JOIN_ROUND, PS_ENDCAP_FLAT, None), &[(2, 5), (10, 5)], false, CLIP).unwrap();
    assert_eq!(region.bounds(), Some(WindowRect { left: 2, top: 3, right: 10, bottom: 7 }));
    assert_eq!(region.rects().len(), 1);
}

#[test]
fn square_caps_grow_half_a_width_past_each_end() {
    let region = wide_lines(stroke(4, PS_JOIN_ROUND, PS_ENDCAP_SQUARE, None), &[(2, 5), (10, 5)], false, CLIP).unwrap();
    assert_eq!(region.bounds(), Some(WindowRect { left: 0, top: 3, right: 12, bottom: 7 }));
}

#[test]
fn round_caps_add_the_pen_disc_at_both_ends() {
    let region = wide_lines(stroke(4, PS_JOIN_ROUND, PS_ENDCAP_ROUND, None), &[(2, 5), (10, 5)], false, CLIP).unwrap();
    assert!(covers(&region, 11, 5) && covers(&region, 0, 5));
    assert!(!covers(&region, 12, 3), "the disc leaves its bounding square's corners");
}

#[test]
fn a_mitred_corner_reaches_the_outer_point_a_bevelled_one_cuts() {
    let points = [(0, 0), (10, 0), (10, 10)];
    let mitre = wide_lines(stroke(4, PS_JOIN_MITER, PS_ENDCAP_FLAT, None), &points, false, CLIP).unwrap();
    let bevel = wide_lines(stroke(4, PS_JOIN_BEVEL, PS_ENDCAP_FLAT, None), &points, false, CLIP).unwrap();
    assert!(covers(&mitre, 11, -2));
    assert!(!covers(&bevel, 11, -2));
    // A mitre longer than the limit allows falls back to the bevel.
    let mut tight = stroke(4, PS_JOIN_MITER, PS_ENDCAP_FLAT, None);
    tight.miter_limit = 1.0;
    assert_eq!(wide_lines(tight, &points, false, CLIP).unwrap().rects(), bevel.rects());
}

#[test]
fn dashed_runs_paint_each_dash_and_leave_the_gaps() {
    // Flat geometric dashes at width two: six on, two off.
    let pattern = WideDashes::geometric(1, 2, PS_ENDCAP_FLAT).unwrap();
    let region = wide_lines(stroke(2, PS_JOIN_ROUND, PS_ENDCAP_FLAT, Some(pattern)), &[(0, 5), (20, 5)], false, CLIP).unwrap();
    let expected: alloc::vec::Vec<bool> = (0..20).map(|x| !(6..8).contains(&x) && !(14..16).contains(&x)).collect();
    assert_eq!(row(&region, 5, 0, 20), expected);
}

#[test]
fn geometric_tables_scale_by_width_and_give_way_to_caps() {
    assert_eq!(WideDashes::geometric(1, 3, PS_ENDCAP_FLAT), Some(WideDashes::new(&[9, 3])));
    let round = WideDashes::geometric(1, 3, PS_ENDCAP_ROUND).unwrap();
    assert_eq!((round.dashes[0], round.dashes[1], round.total), (6, 6, 12));
    assert_eq!(WideDashes::geometric(0, 3, PS_ENDCAP_FLAT), None);
    assert_eq!(WideDashes::new(&[2, 3, 4]).total, 18, "an odd count runs twice per cycle");
}

#[test]
fn the_plan_strokes_wide_only_past_one_pixel_and_dashes_only_geometric_pens() {
    let mut gdi = GdiManager::new();
    let handle = gdi.create_pen(1, 3, 0).unwrap();
    let plain = gdi.pen_description(handle, 0).unwrap();
    assert_eq!(plan(&plain, 1, 10.0), None);
    assert_eq!(plan(&plain, 3, 10.0).unwrap().dashes, None, "a wide cosmetic dashed pen strokes solid");
    let style = GEOMETRIC | PS_ENDCAP_FLAT | PS_JOIN_MITER | 1;
    let handle = gdi.create_ext_pen(style, 3, BS_SOLID, 0, &[]).unwrap();
    let geometric = gdi.pen_description(handle, 0).unwrap();
    let wide = plan(&geometric, 3, 10.0).unwrap();
    assert_eq!((wide.join, wide.endcap, wide.dashes), (PS_JOIN_MITER, PS_ENDCAP_FLAT, Some(WideDashes::new(&[9, 3]))));
    let handle = gdi.create_pen(5, 3, 0).unwrap();
    let null = gdi.pen_description(handle, 0).unwrap();
    assert_eq!(plan(&null, 3, 10.0), None);
}
