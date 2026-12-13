//! Bounds every drawing primitive adds: its geometric rectangle cut to the clip extents.
use crate::win32_gdi::*;

/// Bounds flags: start accumulating, and clear what was accumulated.
const DCB_ENABLE: u32 = 0x0004;
const DCB_RESET: u32 = 0x0001;
const DCB_DISABLE: u32 = 0x0008;

fn colors() -> SharedDcColors { SharedDcColors { brush: 0, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) } }

fn accumulating(width: i32, height: i32) -> (GdiManager, u32) {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(width, height).unwrap();
    gdi.set_bounds_rect(dc, None, DCB_ENABLE | DCB_RESET).unwrap();
    (gdi, dc)
}

fn take(gdi: &mut GdiManager, dc: u32) -> Option<Rect> { gdi.get_bounds_rect(dc, true, DCB_RESET).unwrap().1 }

fn rect(left: i32, top: i32, right: i32, bottom: i32) -> Option<Rect> { Some(Rect { left, top, right, bottom }) }

#[test]
fn a_pattern_blit_adds_its_rectangle_cut_to_the_surface() {
    let (mut gdi, dc) = accumulating(200, 400);
    gdi.pat_blt(dc, 10, 10, 100, 310, PATCOPY).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(10, 10, 110, 320));
    gdi.pat_blt(dc, 150, 300, 100, 200, PATCOPY).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(150, 300, 200, 400));
    // A mirrored extent covers the same pixels as its normalized one.
    gdi.pat_blt(dc, 20, 20, -10, -10, PATCOPY).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(11, 11, 21, 21));
}

#[test]
fn copies_gradients_and_pixels_add_their_destination_rectangles() {
    let (mut gdi, dc) = accumulating(400, 400);
    let src = gdi.create_dc(64, 64).unwrap();
    gdi.bit_blt(dc, 100, 100, 32, 16, src, 0, 0, SRCCOPY, colors(), 0).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(100, 100, 132, 116));
    let vertex = |x, y| TriVertex { x, y, red: 0, green: 0, blue: 0, alpha: 0 };
    gdi.gradient_fill(dc, &[vertex(1, 1), vertex(300, 390)], &[0, 1], GRADIENT_FILL_RECT_H).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(1, 1, 300, 390));
    gdi.set_pixel(dc, 5, 6, 0).unwrap();
    gdi.set_pixel(dc, 9, 2, 0).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(5, 2, 10, 7));
}

#[test]
fn a_rectangle_adds_its_outline_corners_and_nothing_accumulates_while_disabled() {
    let (mut gdi, dc) = accumulating(400, 400);
    gdi.rectangle(dc, Rect { left: 10, top: 10, right: 50, bottom: 60 }).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(10, 10, 50, 60));
    gdi.set_bounds_rect(dc, None, DCB_DISABLE).unwrap();
    gdi.pat_blt(dc, 0, 0, 10, 10, PATCOPY).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(0, 0, 0, 0));
}

#[test]
fn a_flood_fill_adds_the_area_it_filled() {
    let (mut gdi, dc) = accumulating(8, 8);
    gdi.ext_flood_fill(dc, 2, 2, 0x00ff_ffff, FLOODFILLBORDER, colors()).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(0, 0, 8, 8));
}

#[test]
fn a_polyline_adds_every_vertex_widened_by_the_pen_reach() {
    let (mut gdi, dc) = accumulating(400, 400);
    // A round-joined, round-capped geometric pen of width 15 reaches (15 + 2 + 1) / 2 pixels.
    let pen = gdi.create_ext_pen(PS_GEOMETRIC, 15, BS_SOLID, 0, &[]).unwrap();
    gdi.select_pen(dc, pen).unwrap();
    let points = [Point { x: 100, y: 100 }, Point { x: 200, y: 120 }, Point { x: 150, y: 200 }];
    gdi.poly_poly_draw(dc, &points, &[3], POLY_POLYLINE).unwrap();
    assert_eq!(take(&mut gdi, dc), rect(91, 91, 210, 210));
}

#[test]
fn memory_bounds_follow_the_bitmap_at_query_time_and_respect_explicit_clips() {
    let (mut gdi, dc) = accumulating(1, 1);
    let bitmap = gdi.create_bitmap(64, 64, 1, 32, None).unwrap();
    gdi.set_text_position(dc,(20,20)).unwrap();
    gdi.pen_line_to(dc,(50,40),None).unwrap();
    assert_eq!(gdi.get_bounds_rect(dc,true,0).unwrap().1, rect(20,20,1,1));
    gdi.select_bitmap(dc,bitmap).unwrap();
    assert_eq!(take(&mut gdi,dc), rect(20,20,51,41));
    gdi.intersect_clip_rect(dc,rect(10,10,32,32).unwrap()).unwrap();
    gdi.pen_line_to(dc,(5,5),None).unwrap();
    assert_eq!(take(&mut gdi,dc), rect(10,10,32,32));
}
