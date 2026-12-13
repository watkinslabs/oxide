//! Device-independent image transfers and their row banding.
use super::*;
use crate::win32_gdi::{GdiManager, GdiError, BI_RGB, SharedDcColors, BltCoords, SRCCOPY, COLORONCOLOR};

fn header(width: i32, height: i32, bit_count: u16) -> DibHeader {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&width.to_le_bytes());
    bytes[8..12].copy_from_slice(&height.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&bit_count.to_le_bytes());
    bytes[16..20].copy_from_slice(&BI_RGB.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

#[test]
fn matching_indexed_tables_preserve_indices_even_for_duplicate_colours() {
    let mut gdi = GdiManager::new();
    for (depth, a, b) in [(1, 0xa0, 0x40), (4, 0xf1, 0x2e), (8, 0xf0, 0x0f)] {
        let table = alloc::vec![Rgb { red: 0, green: 0, blue: 0 }; 1 << depth];
        let head = header(3, -2, depth);
        let handle = gdi.create_dib_section(head, super::super::DIB_RGB_COLORS, &table, [0; 3]).unwrap();
        let mut bits = [a, 0, 0, 0, b, 0, 0, 0];
        if depth == 8 { bits[2] = 0xff; }
        gdi.bitmap_mut(handle).unwrap().storage_mut().0[..8].copy_from_slice(&bits);
        let mut out = [0; 8];
        assert_eq!(gdi.take_dib_rows(handle, &head, &table, [0; 3], &mut out, 0, 2), Ok(2));
        assert_eq!(out, bits, "depth {depth}");
        let flipped = header(3, 2, depth);
        gdi.take_dib_rows(handle, &flipped, &table, [0; 3], &mut out, 0, 2).unwrap();
        assert_eq!(&out[..4], &bits[4..]);
        assert_eq!(&out[4..], &bits[..4]);
        out.fill(0);
        gdi.put_dib_rows(handle, &head, &table, [0; 3], &out, 0, 2).unwrap();
        assert_eq!(&gdi.bitmap(handle).unwrap().bits()[..8], &out);
        gdi.put_dib_rows(handle, &head, &table, [0; 3], &bits, 0, 2).unwrap();
        assert_eq!(&gdi.bitmap(handle).unwrap().bits()[..8], &bits);
    }
}

#[test]
fn reordered_palettes_still_convert_colours_in_both_directions() {
    let mut gdi = GdiManager::new();
    let black = Rgb { red: 0, green: 0, blue: 0 };
    let white = Rgb { red: 255, green: 255, blue: 255 };
    let head = header(2, -1, 1);
    let handle = gdi.create_dib_section(head, super::super::DIB_RGB_COLORS, &[black, white], [0; 3]).unwrap();
    let bits = [0x80, 0, 0, 0];
    gdi.put_dib_rows(handle, &head, &[white, black], [0; 3], &bits, 0, 1).unwrap();
    assert_eq!(gdi.bitmap(handle).unwrap().bits()[0], 0x40);
    let mut out = [0; 4];
    gdi.take_dib_rows(handle, &head, &[white, black], [0; 3], &mut out, 0, 1).unwrap();
    assert_eq!(out, bits);
}

fn colors() -> SharedDcColors { SharedDcColors { brush: 0, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) } }

#[test]
fn a_bottom_up_image_reads_its_last_stored_row_as_the_top_display_row() {
    let head = header(1, 2, 32);
    // Stored rows run bottom first: the second stored row is the top one.
    let bits = [0xff, 0, 0, 0, 0, 0xff, 0, 0];
    let image = DibImage { header: &head, table: &[], masks: crate::win32_gdi::default_masks(32), bits: &bits };
    assert_eq!(image.pixel(0, 0), Some(0x0000_ff00));
    assert_eq!(image.pixel(0, 1), Some(0x0000_00ff));
    assert_eq!(image.pixel(0, 2), None);
    let top_down = header(1, -2, 32);
    let flipped = DibImage { header: &top_down, table: &[], masks: crate::win32_gdi::default_masks(32), bits: &bits };
    assert_eq!(flipped.pixel(0, 0), Some(0x0000_00ff));
    assert_eq!(flipped.pixel(0, 1), Some(0x0000_ff00));
}

#[test]
fn the_transfer_band_selects_the_rows_the_scan_line_and_count_name() {
    // A bottom-up image counts its band from the last row up.
    assert_eq!(transfer_band(false, 4, 0, 4), (0, 0, 4, 4));
    assert_eq!(transfer_band(false, 4, 0, 2), (0, 2, 4, 2));
    assert_eq!(transfer_band(false, 4, 1, 4), (-1, 1, 4, 3));
    // A scan line past the image selects an empty band.
    assert_eq!(transfer_band(false, 4, 4, 4), (-4, 4, 4, 0));
    // A top-down image counts from the first, and is not limited by height.
    assert_eq!(transfer_band(true, 4, 0, 4), (0, 0, 4, 4));
    assert_eq!(transfer_band(true, 4, 0, 2), (2, 0, 2, 2));
    assert_eq!(transfer_band(true, 4, 1, 2), (1, 0, 2, 2));
}

#[test]
fn caller_rows_land_in_the_bitmap_and_read_back_through_a_query() {
    let mut gdi = GdiManager::new();
    let bitmap = gdi.create_bitmap(2, 2, 1, 32, None).unwrap();
    let head = header(2, 2, 32);
    let masks = crate::win32_gdi::default_masks(32);
    // Stored rows run bottom first, so the second stored row displays on top.
    let mut bits = [0u8; 16];
    for (index, word) in [1u32, 2, 3, 4].iter().enumerate() { bits[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes()); }
    assert_eq!(gdi.put_dib_rows(bitmap, &head, &[], masks, &bits, 0, 2), Ok(2));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(0, 0), Some(3));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(1, 0), Some(4));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(0, 1), Some(1));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(1, 1), Some(2));
    let mut out = [0u8; 16];
    assert_eq!(gdi.take_dib_rows(bitmap, &head, &[], masks, &mut out, 0, 2), Ok(2));
    assert_eq!(out, bits);
}

#[test]
fn a_short_row_count_transfers_only_its_band() {
    let mut gdi = GdiManager::new();
    let bitmap = gdi.create_bitmap(1, 4, 1, 32, None).unwrap();
    let head = header(1, 4, 32);
    let masks = crate::win32_gdi::default_masks(32);
    let bits = [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0];
    // The scan line counts from the image's first stored row, which is its
    // bottom one, so two rows land at the bottom of the bitmap.
    assert_eq!(gdi.put_dib_rows(bitmap, &head, &[], masks, &bits, 0, 2), Ok(2));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(0, 0), Some(0));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(0, 1), Some(0));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(0, 2), Some(2));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(0, 3), Some(1));
    assert_eq!(gdi.put_dib_rows(bitmap, &head, &[], masks, &bits, 4, 2), Ok(0));
}

#[test]
fn a_query_reports_the_bitmaps_own_shape() {
    let mut gdi = GdiManager::new();
    let bitmap = gdi.create_bitmap(3, 5, 1, 32, None).unwrap();
    let head = gdi.dib_query_header(bitmap).unwrap();
    assert_eq!((head.width, head.height, head.bit_count, head.planes), (3, 5, 32, 1));
    assert_eq!(head.compression, crate::win32_gdi::BI_BITFIELDS);
    assert_eq!(head.size_image, 60);
    assert_eq!(head.clr_used, 0);
    let indexed = gdi.create_bitmap(2, 2, 1, 8, None).unwrap();
    let head = gdi.dib_query_header(indexed).unwrap();
    assert_eq!(head.compression, BI_RGB);
    assert_eq!(head.clr_used, 256);
    assert_eq!(gdi.dib_query_header(99), Err(GdiError::NoSuchObject));
}

#[test]
fn an_indexed_image_resolves_through_the_colour_table_the_caller_supplied() {
    let mut gdi = GdiManager::new();
    let bitmap = gdi.create_bitmap(2, 1, 1, 32, None).unwrap();
    let head = header(2, 1, 8);
    let table = [Rgb { red: 0x11, green: 0x22, blue: 0x33 }, Rgb { red: 0x44, green: 0x55, blue: 0x66 }];
    // Eight-bit rows pad to four bytes.
    let bits = [0, 1, 0, 0];
    assert_eq!(gdi.put_dib_rows(bitmap, &head, &table, [0; 3], &bits, 0, 1), Ok(1));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(0, 0), Some(0x0011_2233));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(1, 0), Some(0x0044_5566));
}

#[test]
fn a_caller_image_draws_straight_onto_a_device_context() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 1).unwrap();
    let head = header(2, 1, 32);
    let masks = crate::win32_gdi::default_masks(32);
    let bits = [0, 0, 0xff, 0, 0, 0xff, 0, 0];
    let whole = BltCoords { x: 0, y: 0, width: 2, height: 1 };
    assert_eq!(gdi.draw_dib(dc, whole, whole, &head, &[], masks, &bits, 0, 1, SRCCOPY, colors(), COLORONCOLOR, None), Ok(1));
    assert_eq!(gdi.pixels(dc).unwrap(), &[0x00ff_0000, 0x0000_ff00]);
    assert_eq!(gdi.draw_dib(99, whole, whole, &head, &[], masks, &bits, 0, 1, SRCCOPY, colors(), COLORONCOLOR, None), Err(GdiError::NoSuchObject));
}

/// A read-back with a depth and no destination answers the image size of the
/// caller's own header: the size a caller then allocates before asking again
/// for rows. Leaving it unwritten handed back a zero-byte allocation that the
/// row read-back then overran.
#[test]
fn a_depth_query_without_a_destination_answers_the_callers_image_size() {
    let bottom_up = header(16, 16, 32);
    assert_eq!(dib_readback(&bottom_up, 0, 16, false), Some(DibReadback::Size { size_image: 16 * 16 * 4 }));
    // No rows, or a first row past the image, nulls the destination as well.
    assert_eq!(dib_readback(&bottom_up, 0, 0, true), Some(DibReadback::Size { size_image: 1024 }));
    assert_eq!(dib_readback(&bottom_up, 16, 4, true), Some(DibReadback::Size { size_image: 1024 }));
    // Rows padded to four bytes: an 11-pixel 1-bit image is 4 bytes a row.
    assert_eq!(dib_readback(&header(11, -11, 1), 0, 11, false), Some(DibReadback::Size { size_image: 44 }));
    assert_eq!(dib_readback(&header(16, 16, 0), 0, 16, false), Some(DibReadback::Shape));
    assert_eq!(dib_readback(&bottom_up, 0, 16, true), Some(DibReadback::Rows { size_image: 1024 }));
}

#[test]
fn a_read_back_refuses_a_header_the_reference_refuses() {
    assert_eq!(dib_readback(&header(0, 16, 32), 0, 16, false), None);
    assert_eq!(dib_readback(&header(16, 0, 32), 0, 16, true), None);
    assert_eq!(dib_readback(&header(16, 16, 12), 0, 16, false), None);
    // A depth query asks for rows only when it passes a destination.
    assert_eq!(dib_readback(&header(16, 16, 0), 0, 16, true), None);
    let mut rle = header(16, 16, 8);
    rle.compression = crate::win32_gdi::BI_RLE8;
    assert_eq!(dib_readback(&rle, 0, 16, false), Some(DibReadback::Size { size_image: 256 }));
    assert_eq!(dib_readback(&rle, 0, 16, true), None);
    let mut planeless = header(16, 16, 32);
    planeless.planes = 0;
    assert_eq!(dib_readback(&planeless, 0, 16, true), None);
    assert_eq!(dib_readback(&planeless, 0, 0, false), Some(DibReadback::Size { size_image: 1024 }));
}

/// The destination holds the rows the request named, so the bytes written back
/// stop at that band even though the header describes a taller image.
#[test]
fn a_band_read_back_writes_only_the_bands_bytes() {
    assert_eq!(dib_band_bytes(&header(16, 16, 32), 1), Some(64));
    assert_eq!(dib_band_bytes(&header(16, -16, 32), 16), Some(1024));
    assert_eq!(dib_band_bytes(&header(16, 16, 32), 40), Some(1024));
    assert_eq!(dib_band_bytes(&header(11, 11, 1), 3), Some(12));
}

#[test]
fn mono_ddb_draw_dib_keys_on_the_stored_white_word_before_stretching() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1, 1).unwrap();
    let mask = gdi.create_bitmap(8, 1, 1, 1, None).unwrap();
    gdi.select_bitmap(dc, mask).unwrap();
    let dst = BltCoords { x: 0, y: 0, width: 8, height: 1 };
    let src = BltCoords { x: 1, y: 1, width: 4, height: 1 };
    let mut bits = [0u8; 40];
    for (offset, word) in [0x00ffffffu32, 0xffffffff, 0x00fefefe, 0].iter().enumerate() {
        bits[4 + offset*4..8 + offset*4].copy_from_slice(&word.to_le_bytes());
    }
    let state = SharedDcColors { background: 0, ..colors() };
    let head = header(5, 2, 32);
    let image = DibImage::new(&head, &[], [0; 3], &bits);
    gdi.stretch_dib_image(dc, dst, src, image, SRCCOPY, state, COLORONCOLOR, None).unwrap();
    assert_eq!(gdi.bitmap(mask).unwrap().bits()[0], 0xc0);
}

#[test]
fn mono_ddb_copy_keeps_duplicate_dib_indices_in_both_directions() {
    let mut gdi = GdiManager::new();
    let (src, dst) = (gdi.create_dc(1,1).unwrap(), gdi.create_dc(1,1).unwrap());
    let mask = gdi.create_bitmap(4, 1, 1, 1, Some(&[0x50,0])).unwrap();
    let table = [Rgb::default(); 16];
    let image = gdi.create_dib_section(header(4,-1,4), super::super::DIB_RGB_COLORS, &table, [0;3]).unwrap();
    gdi.select_bitmap(src, mask).unwrap();
    gdi.select_bitmap(dst, image).unwrap();
    let state = SharedDcColors { text: 0x10ff0003, background: 0x10ff0007, ..colors() };
    gdi.bit_blt(dst,0,0,4,1,src,0,0,SRCCOPY,state,0).unwrap();
    assert_eq!(&gdi.bitmap(image).unwrap().bits()[..2], &[0x37,0x37]);
    gdi.bit_blt(src,0,0,4,1,dst,0,0,SRCCOPY,state,state.text).unwrap();
    assert_eq!(gdi.bitmap(mask).unwrap().bits()[0] & 0xf0, 0xa0);
}

#[test]
fn mono_ddb_mirrored_subrect_keeps_phase_when_source_is_partially_outside() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1, 1).unwrap();
    let mask = gdi.create_bitmap(8, 1, 1, 1, Some(&[0xc0,0])).unwrap();
    gdi.select_bitmap(dc, mask).unwrap();
    let dst = BltCoords { x: 0, y: 0, width: 8, height: 1 };
    // Source columns 5 (outside), 4 (black), 3 (white), 2 (black), each doubled.
    let src = BltCoords { x: 5, y: 0, width: -4, height: 1 };
    let head = header(5, -1, 8);
    let table = [Rgb::default(), Rgb::from_xrgb(0xffffff)];
    let bits = [0, 0, 0, 1, 0, 0, 0, 0];
    let image = DibImage::new(&head, &table, [0; 3], &bits);
    gdi.stretch_dib_image(dc, dst, src, image, SRCCOPY, colors(), COLORONCOLOR, None).unwrap();
    assert_eq!(gdi.bitmap(mask).unwrap().bits()[0], 0xcc);
}

#[test]
fn mono_ddb_sparse_copy_uses_original_image_offsets_and_only_writes_supplied_pixels() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1, 1).unwrap();
    let mask = gdi.create_bitmap(8, 1, 1, 1, Some(&[0xff,0])).unwrap();
    gdi.select_bitmap(dc, mask).unwrap();
    let dst = BltCoords { x: 0, y: 0, width: 4, height: 1 };
    let src = BltCoords { x: 2, ..dst };
    let head = header(8, -1, 8);
    let table = [Rgb::default(), Rgb::from_xrgb(0xffffff)];
    let image = DibImage::new(&head, &table, [0; 3], &[0;8]);
    let written = [false, false, true, false, false, true, false, false];
    gdi.stretch_dib_image(dc, dst, src, image, SRCCOPY, colors(), COLORONCOLOR, Some(&written)).unwrap();
    assert_eq!(gdi.bitmap(mask).unwrap().bits()[0], 0x6f);
}

#[test]
fn brush_conversion_preserves_the_unused_bit_of_matching_555_words() {
    use crate::win32_gdi::{DIB_RGB_COLORS, PATCOPY};
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1,1).unwrap();
    let head = header(2,-1,16);
    let dst = gdi.create_dib_section(head, DIB_RGB_COLORS, &[], [0;3]).unwrap();
    gdi.select_bitmap(dc, dst).unwrap();
    let bits = [0xff,0xff,0x00,0x80];
    let brush = gdi.create_dib_pattern_brush(&head, DIB_RGB_COLORS, &[], [0;3], &bits, 1).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    gdi.pat_blt_shared_colors(dc,0,0,2,1,PATCOPY,colors()).unwrap();
    assert_eq!(&gdi.bitmap(dst).unwrap().bits()[..4], &bits);
}

#[test]
fn brush_conversion_maps_direct_color_cells_to_the_same_indices_as_bulk_copies() {
    use crate::win32_gdi::{DIB_RGB_COLORS, PATCOPY};
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1,1).unwrap();
    let table: alloc::vec::Vec<_> = (0..256).map(|i| Rgb::from_xrgb(i * 0x010101)).collect();
    let dst = gdi.create_dib_section(header(4,-1,8), DIB_RGB_COLORS, &table, [0;3]).unwrap();
    gdi.select_bitmap(dc, dst).unwrap();
    let bits = [0,0,0,0,255,255,255,0];
    let brush = gdi.create_dib_pattern_brush(&header(2,-1,32), DIB_RGB_COLORS, &[], [0;3], &bits, 1).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    gdi.pat_blt_shared_colors(dc,0,0,4,1,PATCOPY,colors()).unwrap();
    assert_eq!(&gdi.bitmap(dst).unwrap().bits()[..4], &[4,252,4,252]);
}

#[test]
fn brush_conversion_compares_original_colorrefs_when_mapping_the_mono_background() {
    use crate::win32_gdi::{DIB_RGB_COLORS, PATCOPY};
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1,1).unwrap();
    let table = [Rgb::from_xrgb(0x0001ff), Rgb::from_xrgb(0xff0000)];
    let dst = gdi.create_dib_section(header(4,-1,1), DIB_RGB_COLORS, &table, [0;3]).unwrap();
    gdi.select_bitmap(dc, dst).unwrap();
    let state = SharedDcColors { background: 0xff00, ..colors() };
    for (x, color) in [0xff00,0x0200ff00,0x02ff0100,0x020000ff].into_iter().enumerate() {
        let brush = gdi.create_solid_brush_colorref(color).unwrap();
        gdi.select_brush(dc, brush).unwrap();
        gdi.pat_blt_shared_colors(dc,x as i32,0,1,1,PATCOPY,state).unwrap();
    }
    assert_eq!(gdi.bitmap(dst).unwrap().bits()[0] & 0xf0, 0x50);
}

#[test]
fn zero_depth_query_rejects_jpeg_and_png_even_without_rows() {
    for compression in [4, 5] {
        let request = DibHeader { compression, ..header(2, 2, 0) };
        assert_eq!(dib_readback(&request, 0, 0, true), None);
        assert_eq!(dib_readback(&request, 0, 1, false), Some(DibReadback::Shape));
    }
}

#[test]
fn query_layout_never_overwrites_the_table_or_extended_fields() {
    let mut h = header(8, 2, 1);
    h.clr_used = 2;
    for (size, len) in [(12,12), (40,40), (108,40), (124,40)] {
        let mut bytes = [0xa5; 128];
        assert_eq!(h.write_query(size, &mut bytes), Some(len));
        assert_eq!(&bytes[..4], &size.to_le_bytes());
        assert!(bytes[len..].iter().all(|v| *v == 0xa5));
        let decoded = DibHeader::parse(&bytes[..len]).unwrap();
        assert_eq!((decoded.width,decoded.height,decoded.planes,decoded.bit_count), (8,2,1,1));
        assert_eq!(decoded.clr_used, 0);
    }
    let mut short = [0xa5; 11];
    assert_eq!(h.write_query(12, &mut short), None);
    assert_eq!(short, [0xa5;11]);
}
