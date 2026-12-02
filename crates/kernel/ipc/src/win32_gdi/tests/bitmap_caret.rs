//! Bitmap caret copy: extent from the bitmap, XOR pixels resolved as a device-dependent copy.
use super::super::super::{GdiManager, GdiError};
use alloc::vec;

#[test]
fn monochrome_caret_copy_maps_index_zero_to_black_and_one_to_white() {
    let mut gdi = GdiManager::new();
    // Rows 0b1010_0000 and 0b0110_0000: four pixels wide, two high.
    let bitmap = gdi.create_bitmap(4, 2, 1, 1, Some(&[0xa0, 0, 0x60, 0])).unwrap();
    let w = 0x00ff_ffff;
    assert_eq!(gdi.caret_image(bitmap, 64), Ok((4, 2, vec![w, 0, w, 0, 0, w, w, 0])));
}

#[test]
fn color_caret_copy_drops_alpha_and_keeps_rgb() {
    let mut gdi = GdiManager::new();
    let bitmap = gdi.create_bitmap(2, 1, 1, 32, Some(&[0x44, 0x33, 0x22, 0x11, 0x80, 0x80, 0x80, 0xff])).unwrap();
    assert_eq!(gdi.caret_image(bitmap, 64), Ok((2, 1, vec![0x0022_3344, 0x0080_8080])));
}

#[test]
fn caret_copy_is_independent_of_the_source_and_bounded() {
    let mut gdi = GdiManager::new();
    let bitmap = gdi.create_bitmap(3, 3, 1, 32, None).unwrap();
    assert_eq!(gdi.caret_image(bitmap, 8), Err(GdiError::InvalidDimensions));
    let image = gdi.caret_image(bitmap, 9).unwrap();
    gdi.delete_bitmap(bitmap).unwrap();
    assert_eq!(image, (3, 3, vec![0; 9]));
    assert_eq!(gdi.caret_image(bitmap, 9), Err(GdiError::NoSuchObject));
}
