//! Pattern brushes copied from a packed DIB: usage admission, the fixed
//! palette-index table, row order and channel masks.
use super::*;
use super::super::{DIB_PAL_COLORS, DIB_RGB_COLORS, BI_RLE8, INFO_HEADER_BYTES};
use alloc::vec;

const WHITE: u32 = 0x00ff_ffff;
const RED: u32 = 0x00ff_0000;

fn header(width: i32, height: i32, bit_count: u16, compression: u32) -> DibHeader {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&INFO_HEADER_BYTES.to_le_bytes());
    bytes[4..8].copy_from_slice(&width.to_le_bytes());
    bytes[8..12].copy_from_slice(&height.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&bit_count.to_le_bytes());
    bytes[16..20].copy_from_slice(&compression.to_le_bytes());
    bytes[20..24].copy_from_slice(&64u32.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

#[test]
fn palette_indices_take_a_monochrome_image_and_paint_black_and_white() {
    // 1x2 bottom-up: stored row 0 (bottom) has bit 1, row 1 (top) bit 0.
    let bits = [0x80u8, 0, 0, 0, 0, 0, 0, 0];
    let caller = [Rgb { red: 1, green: 2, blue: 3 }, Rgb { red: 4, green: 5, blue: 6 }];
    let pattern = BitmapPattern::from_dib(&header(1, 2, 1, BI_RGB), DIB_PAL_INDICES, &caller, [0; 3], &bits).unwrap();
    assert_eq!((pattern.pixel(0, 0, RED, RED), pattern.pixel(0, 1, RED, RED)), (Some(0), Some(WHITE)));
    let mut gdi = GdiManager::new();
    assert!(gdi.create_dib_pattern_brush(&header(1, 2, 1, BI_RGB), DIB_PAL_INDICES, &[], [0; 3], &bits, 0x1000).is_ok());
}

#[test]
fn usages_past_palette_indices_and_deeper_palette_index_images_are_refused() {
    let bits = vec![0u8; 64];
    assert!(BitmapPattern::from_dib(&header(1, 2, 8, BI_RGB), DIB_PAL_INDICES, &[], [0; 3], &bits).is_none());
    assert!(BitmapPattern::from_dib(&header(1, 2, 1, BI_RGB), DIB_PAL_INDICES + 1, &[], [0; 3], &bits).is_none());
    assert!(BitmapPattern::from_dib(&header(1, 2, 8, BI_RLE8), DIB_RGB_COLORS, &[], [0; 3], &bits).is_none());
    assert!(BitmapPattern::from_dib(&header(1, 2, 1, BI_RGB), DIB_PAL_COLORS, &[], [0; 3], &bits).is_some());
    // Bits shorter than the image are refused rather than read past.
    assert!(BitmapPattern::from_dib(&header(1, 2, 32, BI_RGB), DIB_RGB_COLORS, &[], [0; 3], &bits[..4]).is_none());
}

#[test]
fn an_rgb_pattern_keeps_the_images_row_order_and_masks() {
    let mut bits = vec![0u8; 8];
    bits[4..8].copy_from_slice(&RED.to_le_bytes());
    let pattern = BitmapPattern::from_dib(&header(1, 2, 32, BI_RGB), DIB_RGB_COLORS, &[], [0; 3], &bits).unwrap();
    assert_eq!((pattern.pixel(0, 0, 0, 0), pattern.pixel(0, 1, 0, 0)), (Some(RED), Some(0)));
    // A 5-6-5 bitfield image decodes through its own masks.
    let masks = [0xf800, 0x07e0, 0x001f];
    let pattern = BitmapPattern::from_dib(&header(1, -1, 16, BI_BITFIELDS), DIB_RGB_COLORS, &[], masks, &[0x00, 0xf8, 0, 0]).unwrap();
    assert_eq!(pattern.pixel(0, 0, 0, 0), Some(RED));
}
