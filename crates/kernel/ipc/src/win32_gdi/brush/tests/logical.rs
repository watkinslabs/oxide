use super::*;
use crate::win32_gdi::stock_object;

fn record(gdi: &GdiManager, handle: u32, count: i32) -> (usize, LogBrush) {
    let query = gdi.query_object(handle, count, true).unwrap();
    let mut bytes = [0u8; LOGBRUSH_BYTES];
    bytes[..query.count].copy_from_slice(query.record());
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    (query.count, LogBrush { style: word(0), color: word(4), hatch: u64::from_le_bytes(bytes[8..16].try_into().unwrap()) })
}

#[test]
fn solid_and_stock_brushes_answer_their_creation_colorref() {
    let mut gdi = GdiManager::new();
    for (color, stock) in [(0x00ff_ffff, Some(0)), (0x00c0_c0c0, Some(1)), (0x0080_8080, Some(2)), (0, Some(4)), (0x00ff_0000, None)] {
        let solid = gdi.create_solid_brush_colorref(color).unwrap();
        assert_eq!(record(&gdi, solid, 16), (16, LogBrush { style: BS_SOLID, color, hatch: 0 }));
        if let Some(index) = stock {
            let handle = stock_object(index).unwrap().handle;
            assert_eq!(record(&gdi, handle, 16).1.color, color);
        }
        gdi.delete_object(solid).unwrap();
        assert!(gdi.query_object(solid, 16, true).is_err());
    }
    // Blue in a COLORREF is the high channel; the raster colour is XRGB blue.
    let blue = gdi.create_solid_brush_colorref(0x00ff_0000).unwrap();
    assert_eq!(gdi.brush_style(blue, 0), Ok(BrushStyle::Solid(0x0000_00ff)));
    let null = stock_object(5).unwrap().handle;
    assert_eq!(record(&gdi, null, 16).1, LogBrush { style: BS_NULL, color: 0, hatch: 0 });
}

#[test]
fn hatch_styles_past_the_drawn_ones_become_solid_records() {
    let mut gdi = GdiManager::new();
    let rgb = 0x0038_220c; // RGB(12,34,56) as COLORREF
    for style in 0..12 {
        let brush = gdi.create_hatch_brush(style, xrgb_colorref(rgb)).unwrap();
        let (size, log) = record(&gdi, brush, 16);
        assert_eq!((size, log.color), (16, rgb));
        if style <= 5 { assert_eq!((log.style, log.hatch), (BS_HATCHED, u64::from(style))); }
        else { assert_eq!((log.style, log.hatch), (BS_SOLID, 0)); }
    }
}

#[test]
fn pattern_records_name_their_source_and_carry_no_colour() {
    let mut gdi = GdiManager::new();
    let bitmap = gdi.create_bitmap(20, 20, 1, 1, None).unwrap();
    let brush = gdi.create_pattern_brush(bitmap).unwrap();
    assert_eq!(record(&gdi, brush, 16).1, LogBrush { style: BS_PATTERN, color: 0, hatch: u64::from(bitmap) });
    let image = crate::win32_gdi::DibHeader { width: 1, height: 1, planes: 1, bit_count: 32, compression: crate::win32_gdi::BI_RGB,
        size_image: 4, x_ppm: 0, y_ppm: 0, clr_used: 0, clr_important: 0, masks: [0; 3] };
    let dib = gdi.create_dib_pattern_brush(&image, crate::win32_gdi::DIB_RGB_COLORS, &[], [0; 3], &[0; 4], 0x7fff_1234_5000).unwrap();
    assert_eq!(record(&gdi, dib, 16).1, LogBrush { style: BS_DIBPATTERN, color: 0, hatch: 0x7fff_1234_5000 });
}

#[test]
fn size_probe_and_short_buffers_follow_the_record_length() {
    let mut gdi = GdiManager::new();
    let brush = gdi.create_solid_brush_colorref(0x0012_3456).unwrap();
    assert_eq!(gdi.query_object(brush, 0, false).unwrap().count, LOGBRUSH_BYTES);
    assert_eq!(gdi.query_object(brush, 4, true).unwrap().count, 4);
    assert_eq!(gdi.query_object(brush, 64, true).unwrap().count, LOGBRUSH_BYTES);
    assert_eq!(gdi.query_object(brush, -1, true).unwrap().count, LOGBRUSH_BYTES);
}

#[test]
fn palette_answers_its_entry_count_word() {
    let mut gdi = GdiManager::new();
    let entries = [crate::win32_gdi::PaletteEntry { red: 1, green: 2, blue: 3, flags: 0 }; 7];
    let palette = gdi.create_palette(0x300, &entries).unwrap();
    let query = gdi.query_object(palette, 8, true).unwrap();
    assert_eq!(query.record(), &7u16.to_le_bytes());
    assert_eq!(gdi.query_object(palette, 0, false).unwrap().count, 2);
    let stock = crate::win32_gdi::DEFAULT_PALETTE_HANDLE;
    assert_eq!(gdi.query_object(stock, 2, true).unwrap().record(), &20u16.to_le_bytes());
}
