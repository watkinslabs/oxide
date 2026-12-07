use super::*;
use crate::win32_gdi::{GdiManager, PS_GEOMETRIC, BS_SOLID};
/// Bounds flags: start accumulating, and clear what was accumulated.
const DCB_ENABLE: u32 = 0x0004;
const DCB_RESET: u32 = 0x0001;

const JOINS: [u32; 3] = [0x0000, 0x1000, 0x2000];
const ENDCAPS: [u32; 3] = [0x0000, 0x0100, 0x0200];

/// The wide-pen estimate a caller can predict: width plus two, then by join and cap.
fn expected_inflate(width: i32, join: u32, endcap: u32) -> i32 {
    let inflate = width + 2;
    match (join, endcap) {
        (0x2000, 0x0100) => (inflate * 5 * 3 + 1) / 2,
        (0x2000, _) => inflate * 5,
        (_, 0x0100) => inflate - inflate / 4,
        _ => (inflate + 1) / 2,
    }
}

#[test]
fn geometric_pens_widen_a_three_segment_run_by_join_and_cap() {
    for i in 0..1000u32 {
        let (join, endcap, width) = (JOINS[(i % 3) as usize], ENDCAPS[((i / 3) % 3) as usize], 1 + i / 9);
        let mut gdi = GdiManager::new();
        let dc = gdi.create_dc(256, 256).unwrap();
        gdi.set_bounds_rect(dc, None, DCB_ENABLE | DCB_RESET).unwrap();
        let pen = gdi.create_ext_pen(PS_GEOMETRIC | join | endcap, width, BS_SOLID, 0, &[]).unwrap();
        gdi.select_pen(dc, pen).unwrap();
        gdi.set_text_position(dc, (100, 100)).unwrap();
        for end in [(160, 100), (100, 160), (160, 160)] { let _ = gdi.pen_line_to(dc, end, None); }
        let (_, rect) = gdi.get_bounds_rect(dc, true, DCB_RESET).unwrap();
        let grow = expected_inflate(width as i32, join, endcap);
        let want = Rect { left: (100 - grow).max(0), top: (100 - grow).max(0), right: (161 + grow).min(256), bottom: (161 + grow).min(256) };
        assert_eq!(rect, Some(want), "width {width} cap {endcap:x} join {join:x}");
    }
}

#[test]
fn cosmetic_and_null_pens_add_only_the_vertex_pixels() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(256, 256).unwrap();
    gdi.set_bounds_rect(dc, None, DCB_ENABLE | DCB_RESET).unwrap();
    gdi.set_text_position(dc, (10, 10)).unwrap();
    gdi.pen_line_to(dc, (20, 20), None).unwrap();
    assert_eq!(gdi.get_bounds_rect(dc, true, 0).unwrap().1, Some(Rect { left: 10, top: 10, right: 21, bottom: 21 }));
    let null = crate::win32_gdi::stock_object(8).unwrap().handle;
    gdi.select_pen(dc, null).unwrap();
    gdi.pen_line_to(dc, (50, 50), None).unwrap();
    assert_eq!(gdi.get_bounds_rect(dc, true, 0).unwrap().1, Some(Rect { left: 10, top: 10, right: 51, bottom: 51 }));
    // A run past the surface is clipped to it.
    gdi.pen_line_to(dc, (300, 30), None).unwrap();
    assert_eq!(gdi.get_bounds_rect(dc, true, 0).unwrap().1, Some(Rect { left: 10, top: 10, right: 256, bottom: 51 }));
}
