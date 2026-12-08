//! Extents of a device-independent stretch, pinned by the conformance
//! suite's twelve 4x4 stretches and the bounds they accumulate.
use super::*;
use crate::win32_gdi::{Rect, SRCAND};

fn c(x: i32, y: i32, width: i32, height: i32) -> BltCoords { BltCoords { x, y, width, height } }

#[test]
fn a_mirrored_non_copy_stretch_runs_forward_one_unit_short() {
    // Equal negative extents under SRCAND move both origins by the extent.
    assert_eq!(stretch_dib_geometry(c(60, 10, -2, -2), c(2, 3, -2, -2), 4, 4, SRCAND),
        Some((c(58, 8, 2, 2), c(0, 1, 2, 2), 4)));
    // A top-down image keeps its row origin and answers its signed height.
    assert_eq!(stretch_dib_geometry(c(60, 100, -2, -2), c(2, 3, -2, -2), 4, -4, SRCAND),
        Some((c(58, 98, 2, 2), c(0, 1, 2, 2), -4)));
    // SRCCOPY stays mirrored; the bottom-up row origin counts from the bottom.
    assert_eq!(stretch_dib_geometry(c(50, 10, -2, -2), c(2, 3, -2, -2), 4, 4, SRCCOPY),
        Some((c(50, 10, -2, -2), c(2, 3, -2, -2), 4)));
}

#[test]
fn the_row_origin_flips_for_bottom_up_images_and_stretched_top_down_copies() {
    assert_eq!(stretch_dib_geometry(c(30, 10, 3, 3), c(1, 1, 3, 3), 4, 4, SRCCOPY).map(|g| g.1), Some(c(1, 0, 3, 3)));
    assert_eq!(stretch_dib_geometry(c(30, 100, 3, 3), c(1, 1, 3, 3), 4, -4, SRCCOPY).map(|g| g.1), Some(c(1, 0, 3, 3)));
    assert_eq!(stretch_dib_geometry(c(40, 100, 3, 3), c(1, 1, 3, 3), 4, -4, SRCAND).map(|g| g.1), Some(c(1, 1, 3, 3)));
    assert_eq!(stretch_dib_geometry(c(10, 100, 4, 4), c(0, 0, 4, 4), 4, -4, SRCCOPY).map(|g| g.1), Some(c(0, 0, 4, 4)));
    // A source wholly past the image draws nothing.
    assert_eq!(stretch_dib_geometry(c(0, 0, 4, 4), c(8, 0, 4, 4), 4, 4, SRCCOPY), None);
}

#[test]
fn the_twelve_suite_stretches_accumulate_the_reference_bounds() {
    let mut bounds = crate::win32_gdi::empty_bounds();
    for (height, y) in [(4, 10), (-4, 100)] {
        for (dst, src, code) in [(c(10, y, 4, 4), c(0, 0, 4, 4), SRCCOPY), (c(20, y, 4, 4), c(0, 0, 4, 4), SRCAND),
            (c(30, y, 3, 3), c(1, 1, 3, 3), SRCCOPY), (c(40, y, 3, 3), c(1, 1, 3, 3), SRCAND),
            (c(50, y, -2, -2), c(2, 3, -2, -2), SRCCOPY), (c(60, y, -2, -2), c(2, 3, -2, -2), SRCAND)] {
            let (dst, _, _) = stretch_dib_geometry(dst, src, 4, height, code).unwrap();
            crate::win32_gdi::add_bounds_rect(&mut bounds, &crate::win32_gdi::blt::span_rect(dst));
        }
    }
    assert_eq!(bounds, Rect { left: 10, top: 8, right: 60, bottom: 104 });
}
