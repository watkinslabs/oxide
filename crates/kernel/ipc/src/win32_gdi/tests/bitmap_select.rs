//! Binding a bitmap to a memory device context.
use super::super::{GdiManager, GdiError};
use crate::win32_gdi::DEFAULT_BITMAP_HANDLE;

#[test]
fn only_a_memory_context_selects_a_bitmap_and_it_takes_the_bitmaps_extent() {
    let mut gdi = GdiManager::new();
    let memory = gdi.create_dc(2, 2).unwrap();
    let display = gdi.create_display_dc(2, 2).unwrap();
    let bitmap = gdi.create_bitmap(6, 5, 1, 32, None).unwrap();
    assert_eq!(gdi.select_bitmap(display, bitmap), Err(GdiError::NoSuchObject));
    // The first selection replaces the context's stock bitmap and reports it.
    assert_eq!(gdi.select_bitmap(memory, bitmap), Ok(DEFAULT_BITMAP_HANDLE));
    assert_eq!(gdi.dc_bitmap(memory), Some(bitmap));
    assert_eq!(gdi.text_state(memory).map(|state| (state.width, state.height)), Ok((6, 5)));
}

#[test]
fn selecting_the_bitmap_a_context_already_holds_changes_nothing() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 2).unwrap();
    let bitmap = gdi.create_bitmap(2, 2, 1, 32, None).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    assert_eq!(gdi.select_bitmap(dc, bitmap), Ok(bitmap));
    let second = gdi.create_bitmap(3, 3, 1, 32, None).unwrap();
    assert_eq!(gdi.select_bitmap(dc, second), Ok(bitmap));
}

#[test]
fn a_bitmap_already_selected_elsewhere_is_refused() {
    let mut gdi = GdiManager::new();
    let first = gdi.create_dc(2, 2).unwrap();
    let second = gdi.create_dc(2, 2).unwrap();
    let bitmap = gdi.create_bitmap(2, 2, 1, 32, None).unwrap();
    gdi.select_bitmap(first, bitmap).unwrap();
    assert_eq!(gdi.select_bitmap(second, bitmap), Err(GdiError::NoSuchObject));
    assert_eq!(gdi.dc_bitmap(second), None);
}

#[test]
fn a_device_dependent_depth_the_device_neither_matches_nor_emulates_is_refused() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 2).unwrap();
    for depth in [4, 8, 16, 24] {
        let bitmap = gdi.create_bitmap(2, 2, 1, depth, None).unwrap();
        assert_eq!(gdi.select_bitmap(dc, bitmap), Err(GdiError::InvalidDimensions));
    }
    // Monochrome and the device's own depth are both selectable.
    for depth in [1, 32] {
        let bitmap = gdi.create_bitmap(2, 2, 1, depth, None).unwrap();
        assert!(gdi.select_bitmap(dc, bitmap).is_ok());
    }
    assert_eq!(gdi.select_bitmap(dc, 99), Err(GdiError::NoSuchObject));
    assert_eq!(gdi.select_bitmap(99, 1), Err(GdiError::NoSuchObject));
}

#[test]
fn a_selected_bitmap_survives_deletion_until_its_context_releases_it() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 2).unwrap();
    let bitmap = gdi.create_bitmap(2, 2, 1, 32, None).unwrap();
    let other = gdi.create_bitmap(2, 2, 1, 32, None).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    assert_eq!(gdi.delete_object(bitmap), Ok(()));
    assert!(gdi.contains_object(bitmap));
    assert_eq!(gdi.select_bitmap(dc, other), Ok(bitmap));
    assert!(!gdi.contains_object(bitmap));
}

#[test]
fn selecting_the_stock_bitmap_releases_the_callers_bitmap_and_restores_one_pixel() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(4, 4).unwrap();
    let bitmap = gdi.create_bitmap(3, 2, 1, 1, None).unwrap();
    assert_eq!(gdi.select_bitmap(dc, DEFAULT_BITMAP_HANDLE), Ok(DEFAULT_BITMAP_HANDLE));
    assert_eq!(gdi.select_bitmap(dc, bitmap), Ok(DEFAULT_BITMAP_HANDLE));
    assert_eq!(gdi.select_bitmap(dc, DEFAULT_BITMAP_HANDLE), Ok(bitmap));
    assert_eq!(gdi.dc_bitmap(dc), None);
    assert_eq!(gdi.text_state(dc).map(|state| (state.width, state.height)), Ok((1, 1)));
    assert_eq!(gdi.pixels(dc).map(|pixels| pixels.len()), Some(1));
    // Released, the bitmap is deleted at once rather than deferred.
    assert_eq!(gdi.delete_object(bitmap), Ok(()));
    assert!(!gdi.contains_object(bitmap));
    let display = gdi.create_display_dc(2, 2).unwrap();
    assert_eq!(gdi.select_bitmap(display, DEFAULT_BITMAP_HANDLE), Err(GdiError::NoSuchObject));
}

/// The disabled-label sequence: render the label into a monochrome memory
/// context, then blend it onto the target through the shadow brush with
/// ternary code 0xB8 wherever the mask is black. Every step that reports a
/// previous object must report a non-null one, since a null answer is the
/// failure the caller checks for.
#[test]
fn disabled_label_mask_sequence_selects_draws_blends_and_restores() {
    use crate::win32_gdi::{SharedDcColors, Rect, TextAttribute};
    const MASK_ROP: u32 = 0x00b8_074a;
    const FACE: u32 = 0x00d4_d0c8;
    const SHADOW: u32 = 0x0080_8080;
    let mut gdi = GdiManager::new();
    let target = gdi.create_dc(4, 2).unwrap();
    gdi.fill_rect(target, Rect { left: 0, top: 0, right: 4, bottom: 2 }, FACE).unwrap();
    let memdc = gdi.create_dc(4, 2).unwrap();
    let mask = gdi.create_bitmap(4, 2, 1, 1, None).unwrap();
    let saved = gdi.select_bitmap(memdc, mask).unwrap();
    assert_ne!(saved, 0);
    gdi.fill_rect(memdc, Rect { left: 0, top: 0, right: 4, bottom: 2 }, 0x00ff_ffff).unwrap();
    gdi.fill_rect(memdc, Rect { left: 1, top: 0, right: 3, bottom: 1 }, 0).unwrap();
    let shadow = gdi.create_solid_brush(SHADOW).unwrap();
    gdi.select_brush(target, shadow).unwrap();
    gdi.set_text_attribute(target, TextAttribute::Foreground, 0).unwrap();
    gdi.set_text_attribute(target, TextAttribute::Background, 0x00ff_ffff).unwrap();
    let colors = SharedDcColors { brush: SHADOW, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) };
    gdi.bit_blt(target, 0, 0, 4, 2, memdc, 0, 0, MASK_ROP, colors, 0x00ff_ffff).unwrap();
    assert_eq!(gdi.pixels(target).unwrap(), &[FACE, SHADOW, SHADOW, FACE, FACE, FACE, FACE, FACE]);
    assert_eq!(gdi.select_bitmap(memdc, saved), Ok(mask));
    assert_eq!(gdi.delete_object(mask), Ok(()));
    assert!(!gdi.contains_object(mask));
}

/// Depth of what a memory context renders into: the stock monochrome bitmap
/// before any selection, then the selected bitmap's. Other contexts have none.
#[test]
fn a_memory_context_reports_the_depth_of_the_surface_it_selected() {
    use crate::win32_gdi::{DibHeader, Rgb, BI_RGB, DIB_RGB_COLORS};
    let mut gdi = GdiManager::new();
    let memory = gdi.create_dc(2, 2).unwrap();
    assert_eq!(gdi.memory_dc_surface_bpp(memory), Ok(Some(1)));
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes()); bytes[4..8].copy_from_slice(&2i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&2i32.to_le_bytes()); bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&8u16.to_le_bytes()); bytes[16..20].copy_from_slice(&BI_RGB.to_le_bytes());
    let table = [Rgb { red: 0, green: 0, blue: 0 }];
    let eight = gdi.create_dib_section(DibHeader::parse(&bytes).unwrap(), DIB_RGB_COLORS, &table, [0; 3]).unwrap();
    gdi.select_bitmap(memory, eight).unwrap();
    assert_eq!(gdi.memory_dc_surface_bpp(memory), Ok(Some(8)));
    let deep = gdi.create_bitmap(2, 2, 1, 32, None).unwrap();
    gdi.select_bitmap(memory, deep).unwrap();
    assert_eq!(gdi.memory_dc_surface_bpp(memory), Ok(Some(32)));
    let window = gdi.acquire_window_dc(5, 4, 4).unwrap();
    assert_eq!(gdi.memory_dc_surface_bpp(window), Ok(None));
    assert_eq!(gdi.memory_dc_surface_bpp(0x99), Err(GdiError::NoSuchObject));
}

#[test]
fn selecting_a_bitmap_makes_its_extent_the_visible_rectangle() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1, 1).unwrap();
    let bitmap = gdi.create_bitmap(256, 128, 1, 1, None).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    assert_eq!(gdi.dc_attr(dc).unwrap().vis_rect, crate::win32_gdi::Rect { left: 0, top: 0, right: 256, bottom: 128 });
    gdi.select_bitmap(dc, DEFAULT_BITMAP_HANDLE).unwrap();
    assert_eq!(gdi.dc_attr(dc).unwrap().vis_rect, crate::win32_gdi::Rect { left: 0, top: 0, right: 1, bottom: 1 });
}
