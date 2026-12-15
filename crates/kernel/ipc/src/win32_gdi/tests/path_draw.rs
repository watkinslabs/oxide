use super::*;
use crate::win32_gdi::{PT_LINETO, PT_MOVETO};
use crate::win32_gdi::region::scan::Point;
use crate::win32_gdi::{GdiManager, Rect};

fn setup() -> (GdiManager, u32) { let mut g = GdiManager::new(); let dc = g.create_dc(10, 10).unwrap(); (g, dc) }

fn square(g: &mut GdiManager, dc: u32) {
    g.begin_path(dc).unwrap();
    g.path_rectangle(dc, 2, 2, 8, 8).unwrap();
    g.end_path(dc).unwrap();
}

#[test]
fn arc_to_records_the_current_position_when_the_path_cursor_differs() {
    use crate::win32_gdi::{ARC, ARC_TO, PT_MOVETO};
    use crate::win32_gdi::xform::Point as XPoint;
    let (mut g, dc) = setup();
    g.set_text_position(dc, (50, 50)).unwrap();
    g.begin_path(dc).unwrap();
    g.arc_internal(dc, ARC, Rect { left: 21, top: 21, right: 39, bottom: 29 },
        XPoint { x: 39, y: 29 }, XPoint { x: 21, y: 21 }).unwrap();
    g.arc_internal(dc, ARC_TO, Rect { left: 23, top: 23, right: 37, bottom: 27 },
        XPoint { x: 37, y: 27 }, XPoint { x: 23, y: 23 }).unwrap();
    g.end_path(dc).unwrap();
    let (points, flags) = g.path_points(dc).unwrap();
    assert!(points.iter().zip(flags).any(|(point, flag)| *point == Point { x: 50, y: 50 } && *flag == PT_MOVETO));
}

#[test]
fn consecutive_arcs_join_without_a_rounding_move() {
    use crate::win32_gdi::{AD_CLOCKWISE, ARC, ARC_TO, PT_BEZIERTO, PT_CLOSEFIGURE, PT_LINETO};
    use crate::win32_gdi::xform::Point as XPoint;
    let mut g = GdiManager::new();
    let dc = g.create_dc(600, 400).unwrap();
    g.begin_path(dc).unwrap();
    g.set_arc_direction(dc, AD_CLOCKWISE).unwrap();
    g.arc_internal(dc, ARC, Rect { left: 200, top: 200, right: 400, bottom: 300 },
        XPoint { x: 200, y: 200 }, XPoint { x: 400, y: 300 }).unwrap();
    g.set_arc_direction(dc, crate::win32_gdi::AD_COUNTERCLOCKWISE).unwrap();
    g.arc_internal(dc, ARC_TO, Rect { left: 210, top: 210, right: 390, bottom: 290 },
        XPoint { x: 390, y: 290 }, XPoint { x: 210, y: 210 }).unwrap();
    g.close_figure(dc).unwrap();
    g.end_path(dc).unwrap();
    let (points, flags) = g.path_points(dc).unwrap();
    assert_eq!(points.len(), 21);
    assert_eq!(flags[11], PT_LINETO);
    assert!(flags[12..20].iter().all(|flag| *flag == PT_BEZIERTO));
    assert_eq!(flags[20], PT_BEZIERTO | PT_CLOSEFIGURE);
}

#[test]
fn filling_paints_the_interior_with_the_selected_brush_and_consumes_the_path() {
    let (mut g, dc) = setup();
    let brush = g.create_solid_brush(0x0000_ff00).unwrap();
    g.select_brush(dc, brush).unwrap();
    square(&mut g, dc);
    assert_eq!(g.fill_path(dc), Ok(()));
    assert_eq!(g.pixels(dc).unwrap()[5 * 10 + 5], 0x0000_ff00);
    assert_eq!(g.pixels(dc).unwrap()[0], 0);
    assert_eq!(g.fill_path(dc), Err(GdiError::InvalidDimensions));
}

#[test]
fn stroking_paints_the_outline_and_leaves_the_interior() {
    let (mut g, dc) = setup();
    let pen = g.create_pen(0, 1, 0x00ff_0000).unwrap();
    g.select_pen(dc, pen).unwrap();
    square(&mut g, dc);
    assert_eq!(g.stroke_path(dc), Ok(()));
    assert_eq!(g.pixels(dc).unwrap()[2 * 10 + 2], 0x00ff_0000);
    assert_eq!(g.pixels(dc).unwrap()[5 * 10 + 5], 0);
    assert_eq!(g.stroke_path(dc), Err(GdiError::InvalidDimensions));
}

#[test]
fn stroking_and_filling_paints_both_the_interior_and_the_outline() {
    let (mut g, dc) = setup();
    let brush = g.create_solid_brush(0x0000_00ff).unwrap();
    let pen = g.create_pen(0, 1, 0x00ff_0000).unwrap();
    g.select_brush(dc, brush).unwrap();
    g.select_pen(dc, pen).unwrap();
    square(&mut g, dc);
    assert_eq!(g.stroke_and_fill_path(dc), Ok(()));
    assert_eq!(g.pixels(dc).unwrap()[5 * 10 + 5], 0x0000_00ff);
    assert_eq!(g.pixels(dc).unwrap()[2 * 10 + 2], 0x00ff_0000);
}

#[test]
fn metafile_path_draw_consumes_without_entering_raster() {
    let mut g = GdiManager::new();
    let dc = g.create_metafile_dc().unwrap();
    square(&mut g, dc);
    assert_eq!(g.stroke_and_fill_path(dc), Ok(()));
    assert_eq!(g.stroke_and_fill_path(dc), Err(GdiError::InvalidDimensions));
}

#[test]
fn metafile_path_draw_uses_pending_record_when_shadow_path_is_missing() {
    let mut g = GdiManager::new();
    let dc = g.create_metafile_dc().unwrap();
    square(&mut g, dc);
    g.dcs.iter_mut().find(|(handle, _)| *handle == dc).unwrap().1.paths.closed = None;
    assert_eq!(g.stroke_and_fill_path(dc), Ok(()));
    assert_eq!(g.stroke_and_fill_path(dc), Err(GdiError::InvalidDimensions));
}

#[test]
fn metafile_path_region_leaves_the_emf_draw_record_pending() {
    let mut g = GdiManager::new();
    let dc = g.create_metafile_dc().unwrap();
    square(&mut g, dc);
    assert!(!g.path_to_region(dc).unwrap().is_empty());
    assert_eq!(g.stroke_and_fill_path(dc), Ok(()));
    assert_eq!(g.stroke_and_fill_path(dc), Err(GdiError::InvalidDimensions));
}

#[test]
fn drawing_a_path_that_was_never_closed_is_refused_without_painting() {
    let (mut g, dc) = setup();
    let brush = g.create_solid_brush(0x0011_2233).unwrap();
    g.select_brush(dc, brush).unwrap();
    g.begin_path(dc).unwrap();
    g.path_rectangle(dc, 0, 0, 10, 10).unwrap();
    assert_eq!(g.fill_path(dc), Err(GdiError::InvalidDimensions));
    assert_eq!(g.stroke_and_fill_path(dc), Err(GdiError::InvalidDimensions));
    assert_eq!(g.pixels(dc).unwrap()[0], 0);
}

#[test]
fn the_device_context_clip_bounds_what_a_path_paints() {
    let (mut g, dc) = setup();
    let brush = g.create_solid_brush(0x0000_ff00).unwrap();
    g.select_brush(dc, brush).unwrap();
    g.intersect_clip_rect(dc, Rect { left: 0, top: 0, right: 5, bottom: 10 }).unwrap();
    square(&mut g, dc);
    g.fill_path(dc).unwrap();
    assert_eq!(g.pixels(dc).unwrap()[5 * 10 + 3], 0x0000_ff00);
    assert_eq!(g.pixels(dc).unwrap()[5 * 10 + 6], 0);
}

#[test]
fn a_line_drawn_while_a_path_is_open_records_instead_of_rasterizing() {
    let (mut g, dc) = setup();
    let pen = g.create_pen(0, 1, 0x00ff_0000).unwrap();
    g.select_pen(dc, pen).unwrap();
    g.begin_path(dc).unwrap();
    g.set_text_position(dc, (1, 1)).unwrap();
    g.pen_line_to(dc, (8, 1), None).unwrap();
    // Nothing reached the surface, and the segment is in the path.
    assert!(g.pixels(dc).unwrap().iter().all(|pixel| *pixel == 0));
    g.end_path(dc).unwrap();
    let (points, flags) = g.path_points(dc).unwrap();
    assert_eq!(points.len(), 2);
    assert_eq!(flags, [PT_MOVETO, PT_LINETO]);
    assert_eq!(points[1], Point { x: 8, y: 1 });
}

#[test]
fn a_rectangle_drawn_while_a_path_is_open_records_one_closed_figure() {
    let (mut g, dc) = setup();
    let brush = g.create_solid_brush(0x0000_00ff).unwrap();
    g.select_brush(dc, brush).unwrap();
    g.begin_path(dc).unwrap();
    g.pen_rectangle(dc, Rect { left: 1, top: 1, right: 5, bottom: 5 }, None).unwrap();
    assert!(g.pixels(dc).unwrap().iter().all(|pixel| *pixel == 0));
    g.end_path(dc).unwrap();
    assert_eq!(g.path_points(dc).map(|(points, _)| points.len()), Ok(4));
}

#[test]
fn the_same_calls_rasterize_once_the_path_is_closed() {
    let (mut g, dc) = setup();
    let brush = g.create_solid_brush(0x0000_00ff).unwrap();
    g.select_brush(dc, brush).unwrap();
    g.pen_rectangle(dc, Rect { left: 1, top: 1, right: 5, bottom: 5 }, None).unwrap();
    assert!(g.pixels(dc).unwrap().iter().any(|pixel| *pixel != 0));
}
