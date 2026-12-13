//! Run-length stream expansion.
use super::*;

fn header(bit_count: u16, compression: u32, size_image: u32) -> DibHeader {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&8i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&8i32.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&bit_count.to_le_bytes());
    bytes[16..20].copy_from_slice(&compression.to_le_bytes());
    bytes[20..24].copy_from_slice(&size_image.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

/// Runs, an end of line, a padded literal, a delta that also cuts a run at
/// the right edge, and the end of the image.
const STREAM: [u8; 20] = [0x03, 0x02, 0x04, 0xf0, 0x00, 0x00, 0x00, 0x03, 0x04, 0x05, 0x06, 0x00,
    0x00, 0x02, 0x01, 0x02, 0x05, 0x80, 0x00, 0x01];

#[test]
fn an_rle8_stream_expands_bottom_row_first_and_reports_what_it_wrote() {
    let image = expand_rle(&header(8, BI_RLE8, 20), &STREAM).unwrap();
    assert_eq!((image.header.compression, image.header.size_image), (BI_RGB, 64));
    let at = |x: i32, y: i32| pixels::raw_pixel(&image.bits, image.header.rows().unwrap(), 8, x, y).unwrap();
    let wrote = |x: i32, y: i32| image.written[(y * 8 + x) as usize];
    let bottom: alloc::vec::Vec<u32> = (0..8).map(|x| at(x, 7)).collect();
    assert_eq!(bottom, [2, 2, 2, 0xf0, 0xf0, 0xf0, 0xf0, 0]);
    assert!(wrote(6, 7) && !wrote(7, 7));
    assert_eq!((at(0, 6), at(1, 6), at(2, 6), at(3, 6)), (4, 5, 6, 0));
    assert!(wrote(2, 6) && !wrote(3, 6));
    // The delta moves to x = 1 + 3 on row 6 - 2; the five-pixel run stops at the edge.
    let moved: alloc::vec::Vec<u32> = (0..8).map(|x| at(x, 4)).collect();
    assert_eq!(moved, [0, 0, 0, 0, 0x80, 0x80, 0x80, 0x80]);
    assert!(!wrote(3, 4) && wrote(4, 4) && wrote(7, 4));
    assert!(!wrote(0, 5) && !wrote(0, 0));
    assert_eq!(image.written.iter().filter(|cell| **cell).count(), 7 + 3 + 4);
}

#[test]
fn an_rle4_run_alternates_nibbles_high_first() {
    let image = expand_rle(&header(4, BI_RLE4, 4), &[0x05, 0x12, 0x00, 0x01]).unwrap();
    let row: alloc::vec::Vec<u32> = (0..6).map(|x| pixels::raw_pixel(&image.bits, image.header.rows().unwrap(), 4, x, 7).unwrap()).collect();
    assert_eq!(row, [1, 2, 1, 2, 1, 0]);
    assert!(expand_rle(&header(8, BI_RLE4, 4), &[0; 4]).is_none());
}

#[test]
fn an_unstretched_copy_leaves_the_pixels_the_stream_never_wrote() {
    use crate::win32_gdi::{BltCoords, GdiManager, Rgb, SharedDcColors, SRCCOPY, COLORONCOLOR};
    let image = expand_rle(&header(8, BI_RLE8, 20), &STREAM).unwrap();
    let table: alloc::vec::Vec<Rgb> = (0..=255u8).map(|v| Rgb { red: v, green: v, blue: v }).collect();
    let colors = SharedDcColors { brush: 0, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) };
    let whole = BltCoords { x: 0, y: 0, width: 8, height: 8 };
    for (clip, untouched) in [(true, 0x0012_3456), (false, 0)] {
        let mut gdi = GdiManager::new();
        let dc = gdi.create_dc(8, 8).unwrap();
        gdi.blit_pixels(dc, 0, 0, 8, 8, 8, &[0x0012_3456; 64]).unwrap();
        gdi.draw_dib(dc, whole, whole, &image.header, &table, [0; 3], &image.bits, 0, 8, SRCCOPY, colors, COLORONCOLOR,
            clip.then_some(&image.written[..])).unwrap();
        let pixels = gdi.pixels(dc).unwrap();
        assert_eq!((pixels[7 * 8], pixels[7 * 8 + 7], pixels[0]), (0x0002_0202, untouched, untouched), "clip {clip}");
    }
}

#[test]
fn sparse_rle_writes_keep_uncovered_bitmap_pixels_and_read_bottom_first() {
    use crate::win32_gdi::{GdiManager, Rgb};
    let table = [Rgb::default(), Rgb::from_xrgb(0xff0000), Rgb::from_xrgb(0xff)];
    for (depth, compression, a, b) in [(4, BI_RLE4, 0x11, 0x22), (8, BI_RLE8, 1, 2)] {
        let mut gdi = GdiManager::new();
        let bitmap = gdi.create_bitmap(4, 2, 1, 32, Some(&[0x44;32])).unwrap();
        let h = DibHeader { width: 4, height: 2, ..header(depth, compression, 12) };
        let image = expand_rle(&h, &[2,a,0,0,0,2,1,0,2,b,0,1]).unwrap();
        assert_eq!(gdi.put_rle_rows(bitmap, &image, &table), Ok(2));
        let target = gdi.bitmap(bitmap).unwrap();
        let kept = 0x44444444;
        for (i, value) in [kept,0xff,0xff,kept,0xff0000,0xff0000,kept,kept].into_iter().enumerate() {
            assert_eq!(target.pixel(i as i32 % 4, i as i32 / 4), Some(value));
        }
    }
}

#[test]
fn reject_oversized_expanded_coverage_before_allocating_rows() {
    let h = DibHeader { width: 8192, height: 8192, ..header(4, BI_RLE4, 2) };
    assert!(expand_rle(&h, &[0,1]).is_none());
}
