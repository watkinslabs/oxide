//! Ordered dithering of brush colours onto monochrome destinations.
use super::*;
use crate::win32_gdi::{GdiManager, PATCOPY};

/// Published 8x8 ordered matrix rows 0 and 7, and 16x16 corner entries.
#[test]
fn the_ordered_matrices_are_the_recursive_bayer_matrices() {
    let row0: alloc::vec::Vec<u32> = (0..8).map(|x| bayer(3, x, 0)).collect();
    assert_eq!(row0, [0, 32, 8, 40, 2, 34, 10, 42]);
    let row7: alloc::vec::Vec<u32> = (0..8).map(|x| bayer(3, x, 7)).collect();
    assert_eq!(row7, [63, 31, 55, 23, 61, 29, 53, 21]);
    assert_eq!((bayer(4, 1, 0), bayer(4, 0, 1), bayer(4, 15, 15), bayer(4, 0, 15)), (128, 192, 85, 255));
}

/// A mid-grey solid brush on a table-less monochrome bitmap paints the 8x8
/// dither cell, not the single entry the foreground rule would pick.
#[test]
fn a_grey_solid_brush_dithers_on_a_table_less_monochrome_bitmap() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1, 1).unwrap();
    let bitmap = gdi.create_bitmap(8, 8, 1, 1, None).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    let brush = gdi.create_solid_brush(0x0080_8080).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    gdi.pat_blt(dc, 0, 0, 8, 8, PATCOPY).unwrap();
    // grey (100 * 128 + 200) / 400 = 32: a cell is white where 32 + m > 63.
    let bitmap = gdi.bitmap(bitmap).unwrap();
    for y in 0..8 { for x in 0..8 {
        let want = if 32 + bayer(3, x, y) > 63 { 0x00ff_ffff } else { 0 };
        assert_eq!(bitmap.pixel(x, y), Some(want), "{x},{y}");
    } }
    let cells = solid_cells(0x0080_8080).unwrap();
    assert_eq!(cells.iter().filter(|cell| **cell != 0).count(), 32);
}

/// Black and white stay solid: only other colours need dithering.
#[test]
fn black_and_white_need_no_dither() {
    assert!(!solid_needs_dither(0) && !solid_needs_dither(0x00ff_ffff));
    assert!(solid_needs_dither(0x0033_aaff));
}

/// A colour pattern drawn into a one-bit destination thresholds each cell at
/// its own pattern coordinates against the 16x16 matrix.
#[test]
fn a_colour_pattern_dithers_into_a_monochrome_destination() {
    use crate::win32_gdi::{DibHeader, BI_RGB, DIB_RGB_COLORS};
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&16i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&(-16i32).to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&32u16.to_le_bytes());
    bytes[16..20].copy_from_slice(&BI_RGB.to_le_bytes());
    let header = DibHeader::parse(&bytes).unwrap();
    let bits: alloc::vec::Vec<u8> = (0..256).flat_map(|_| [0x80u8, 0x80, 0x80, 0]).collect();
    let mut gdi = GdiManager::new();
    let brush = gdi.create_dib_pattern_brush(&header, DIB_RGB_COLORS, &[], [0; 3], &bits, 0x1000).unwrap();
    let dc = gdi.create_dc(1, 1).unwrap();
    let bitmap = gdi.create_bitmap(16, 16, 1, 1, None).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    gdi.pat_blt(dc, 0, 0, 16, 16, PATCOPY).unwrap();
    // Luminance 128: white exactly where 128 + m > 255.
    let bitmap = gdi.bitmap(bitmap).unwrap();
    for y in 0..16 { for x in 0..16 {
        let want = if 128 + bayer(4, x, y) > 255 { 0x00ff_ffff } else { 0 };
        assert_eq!(bitmap.pixel(x, y), Some(want), "{x},{y}");
    } }
}
