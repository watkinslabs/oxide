use super::*;
use crate::win32_gdi::{stock_object, PS_GEOMETRIC};

fn word(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }

#[test]
fn plain_pens_answer_logpen_with_absolute_width_and_colorref() {
    let mut gdi = GdiManager::new();
    let pen = gdi.create_pen(1, -123, 0x0056_3412).unwrap();
    assert_eq!(pen & 0x7f_0000, super::super::TYPE_PEN);
    let query = gdi.query_object(pen, 64, true).unwrap();
    let bytes = query.record();
    assert_eq!(bytes.len(), LOGPEN_BYTES);
    assert_eq!((word(bytes, 0), word(bytes, 4), word(bytes, 8), word(bytes, 12)), (1, 123, 0, 0x0012_3456));
    assert_eq!(gdi.query_object(pen, 0, false).unwrap().count, LOGPEN_BYTES);
    assert_eq!(gdi.query_object(pen, 4, true).unwrap().count, 0);
}

#[test]
fn stock_null_pen_is_one_wide_and_widens_to_extlogpen_only_on_exact_request() {
    let gdi = GdiManager::new();
    let null = stock_object(8).unwrap().handle;
    let bytes = gdi.query_object(null, LOGPEN_BYTES as i32, true).unwrap();
    assert_eq!((word(bytes.record(), 0), word(bytes.record(), 4)), (PS_NULL, 1));
    let ext = gdi.query_object(null, EXTLOGPEN_BYTES as i32, true).unwrap();
    assert_eq!(ext.count, EXTLOGPEN_BYTES);
    assert_eq!((word(ext.record(), 0), word(ext.record(), 4)), (PS_NULL, 0));
    let white = stock_object(6).unwrap().handle;
    assert_eq!(word(gdi.query_object(white, 16, true).unwrap().record(), 12), 0x00ff_ffff);
}

#[test]
fn extended_pens_keep_their_full_style_entries_and_extended_type() {
    let mut gdi = GdiManager::new();
    let style = PS_GEOMETRIC | 0x2000 | 0x100 | 7; // geometric, miter join, square cap, user style
    let pen = gdi.create_ext_pen_logged(style, 9, BS_SOLID, 0x0000_00ff, &[0xabc, 0xdef], 0x00ff_0000, 0x55).unwrap();
    assert_eq!(pen & 0x7f_0000, TYPE_EXTPEN);
    let size = gdi.query_object(pen, 0, false).unwrap().count;
    assert_eq!(size, 28 + 2 * 4);
    assert_eq!(gdi.query_object(pen, size as i32 - 1, true).unwrap().count, 0);
    let query = gdi.query_object(pen, 128, true).unwrap();
    let bytes = query.record();
    assert_eq!((word(bytes, 0), word(bytes, 4), word(bytes, 8), word(bytes, 12)), (style, 9, BS_SOLID, 0x00ff_0000));
    assert_eq!(u64::from_le_bytes(bytes[16..24].try_into().unwrap()), 0x55);
    assert_eq!((word(bytes, 24), word(bytes, 28), word(bytes, 32)), (2, 0xabc, 0xdef));
    // Selection and deletion still treat the extended handle as a pen.
    let dc = gdi.create_dc(2, 2).unwrap();
    gdi.select_pen(dc, pen).unwrap();
    assert_eq!(gdi.selected_object(dc, TYPE_EXTPEN), Some(pen));
}
