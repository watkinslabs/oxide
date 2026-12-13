use super::*;

fn select_quality(gdi: &mut GdiManager, dc: u32, quality: u8, foreground: u32) -> GlyphPaint {
    let mut font = gdi.selected_font(dc).unwrap();
    font.face.quality = quality;
    let handle = gdi.create_font(font).unwrap();
    gdi.select_font(dc, handle).unwrap();
    GlyphPaint { quality: gdi.selected_font(dc).unwrap().face.quality, foreground, background: None }
}

#[test]
fn monochrome_glyphs_are_thresholded_at_half_coverage() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 1).unwrap();
    let paint = select_quality(&mut gdi, dc, NONANTIALIASED_QUALITY, 0xff0000);
    gdi.draw_glyph_mask(dc, 0, 0, 2, 1, &[127, 128], paint).unwrap();
    assert_eq!(gdi.pixels(dc).unwrap(), &[0, 0xff0000]);
}

#[test]
fn gray_glyphs_keep_the_lowest_levels_clear_and_map_half_coverage_on_both_backgrounds() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(4, 1).unwrap();
    let paint = select_quality(&mut gdi, dc, ANTIALIASED_QUALITY, 0xffffff);
    gdi.blit_pixels(dc, 0, 0, 4, 1, 4, &[0x112233, 0, 0xffffff, 0x012345]).unwrap();
    gdi.draw_glyph_mask(dc, 0, 0, 2, 1, &[30, 128], paint).unwrap();
    gdi.draw_glyph_mask(dc, 2, 0, 1, 1, &[128], GlyphPaint { foreground: 0, ..paint }).unwrap();
    gdi.draw_glyph_mask(dc, 3, 0, 1, 1, &[255], GlyphPaint { foreground: 0xabcdee, ..paint }).unwrap();
    assert_eq!(gdi.pixels(dc).unwrap(), &[0x112233, 0xbdbdbd, 0xbdbdbd, 0xabcdee]);
}

#[test]
fn indexed_targets_use_monochrome_coverage_even_with_antialiasing_selected() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 1).unwrap();
    use crate::win32_gdi::{DibHeader, Rgb, DIB_RGB_COLORS};
    let mut bytes = [0; 40];
    bytes[..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&2i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&1i32.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&8u16.to_le_bytes());
    let table = [Rgb { red: 0, green: 0, blue: 0 }, Rgb { red: 255, green: 255, blue: 255 }];
    let bitmap = gdi.create_dib_section(DibHeader::parse(&bytes).unwrap(), DIB_RGB_COLORS, &table, [0; 3]).unwrap();
    gdi.select_bitmap(dc, bitmap).unwrap();
    let paint = select_quality(&mut gdi, dc, ANTIALIASED_QUALITY, 0xffffff);
    gdi.draw_glyph_mask(dc, 0, 0, 2, 1, &[127, 128], paint).unwrap();
    assert_eq!(gdi.get_pixel(dc, 0, 0), Ok(0));
    assert_eq!(gdi.get_pixel(dc, 1, 0), Ok(0xffffff));
}

#[test]
fn opaque_shades_match_transparent_ink_on_the_same_background() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(256, 2).unwrap();
    let bg = 0xcb4281;
    let paint = GlyphPaint { quality: ANTIALIASED_QUALITY, foreground: 0x1d42e6, background: None };
    let mask: alloc::vec::Vec<u8> = (0..=255).collect();
    gdi.fill_rect(dc, Rect { left: 0, top: 0, right: 256, bottom: 1 }, bg).unwrap();
    gdi.draw_glyph_mask(dc, 0, 0, 256, 1, &mask, paint).unwrap();
    gdi.draw_glyph_mask(dc, 0, 1, 256, 1, &mask, GlyphPaint { background: Some(bg), ..paint }).unwrap();
    let (transparent, opaque) = gdi.pixels(dc).unwrap().split_at(256);
    assert_eq!(transparent, opaque);
    assert_eq!(opaque[0], bg);
    assert_eq!(opaque[255], paint.foreground);
    assert!(opaque.iter().all(|color| color & 0xff00 == bg & 0xff00));
}

#[test]
fn mask_clipping_keeps_source_stride_and_rejects_malformed_extents_before_writes() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 2).unwrap();
    let paint = GlyphPaint { quality: NONANTIALIASED_QUALITY, foreground: 1, background: Some(2) };
    gdi.draw_glyph_mask(dc, -1, -1, 3, 3, &[0,0,0, 0,255,0, 0,0,255], paint).unwrap();
    for x in [i32::MIN, i32::MAX] {
        gdi.draw_glyph_mask(dc, x, 0, 2, 1, &[0,0], paint).unwrap();
    }
    assert!(gdi.draw_glyph_mask(dc, 0, 0, 2, 2, &[0,0,0], paint).is_err());
    assert!(gdi.draw_glyph_mask(dc, 0, 0, u32::MAX, u32::MAX, &[0], paint).is_err());
    assert_eq!(gdi.pixels(dc).unwrap(), &[1,2,2,1]);
}

#[test]
fn glyph_header_preserves_opaque_black_and_checks_flags() {
    for background in [None, Some(0), Some(0xabcdef)] {
        let paint = GlyphPaint { quality: ANTIALIASED_QUALITY, foreground: 0x112233, background };
        let address = 0x123456789abc;
        let mut bytes = paint.encode(address);
        assert_eq!(GlyphPaint::decode(&bytes), Some((address, paint)));
        bytes[17] = 2;
        assert_eq!(GlyphPaint::decode(&bytes), None);
        bytes[17] = 1;
        bytes[23] = 1;
        assert_eq!(GlyphPaint::decode(&bytes), None);
    }
}
