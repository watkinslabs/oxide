//! BITMAP and DIBSECTION object records.
use super::*;
use super::super::super::{GdiManager, DibHeader, DIB_RGB_COLORS, DEFAULT_BITMAP_HANDLE};
use super::super::{SectionView, BI_RGB};

fn header(width: i32, height: i32, bit_count: u16, compression: u32) -> DibHeader {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&width.to_le_bytes());
    bytes[8..12].copy_from_slice(&height.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&bit_count.to_le_bytes());
    bytes[16..20].copy_from_slice(&compression.to_le_bytes());
    bytes[24..28].copy_from_slice(&2835i32.to_le_bytes());
    bytes[36..40].copy_from_slice(&7u32.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }
fn u16_at(bytes: &[u8], at: usize) -> u16 { u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) }
fn u64_at(bytes: &[u8], at: usize) -> u64 { u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) }

#[test]
fn a_device_dependent_bitmap_answers_a_bitmap_with_caller_row_bytes_and_no_bits() {
    let mut gdi = GdiManager::new();
    let ddb = gdi.create_bitmap(3, 5, 1, 24, None).unwrap();
    assert_eq!(gdi.query_object(ddb, 0, false).unwrap().count, BITMAP_BYTES);
    assert_eq!(gdi.query_object(ddb, BITMAP_BYTES as i32 - 1, true).unwrap().count, 0);
    // Asking for a DIBSECTION still answers only the BITMAP.
    let query = gdi.query_object(ddb, DIBSECTION_BYTES as i32, true).unwrap();
    let record = query.record();
    assert_eq!(record.len(), BITMAP_BYTES);
    assert_eq!((u32_at(record, 0), u32_at(record, 4), u32_at(record, 8)), (0, 3, 5));
    // Three 24-bit pixels need nine bytes; caller rows round to sixteen bits.
    assert_eq!(u32_at(record, 12), 10);
    assert_eq!((u16_at(record, 16), u16_at(record, 18), u64_at(record, 24)), (1, 24, 0));
}

#[test]
fn a_dib_section_answers_a_dibsection_with_its_header_masks_and_bits_address() {
    let mut gdi = GdiManager::new();
    let section = gdi.create_dib_section(header(3, -2, 32, BI_RGB), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    gdi.set_section_view(section, SectionView { va: 0x7ff0_0000, len: 4096 }).unwrap();
    // No buffer asks for the BITMAP size even for a section.
    assert_eq!(gdi.query_object(section, 0, false).unwrap().count, BITMAP_BYTES);
    let bitmap = gdi.query_object(section, (DIBSECTION_BYTES - 1) as i32, true).unwrap();
    assert_eq!(bitmap.count, BITMAP_BYTES);
    assert_eq!(u64_at(bitmap.record(), 24), 0x7ff0_0000);
    let query = gdi.query_object(section, DIBSECTION_BYTES as i32, true).unwrap();
    let record = query.record();
    assert_eq!(record.len(), DIBSECTION_BYTES);
    assert_eq!((u32_at(record, 4), u32_at(record, 8), u32_at(record, 12)), (3, 2, 12));
    assert_eq!((u16_at(record, 18), u64_at(record, 24)), (32, 0x7ff0_0000));
    // The info header: its size, the absolute height, depth, compression,
    // image size and the caller's resolution and important-colour count.
    assert_eq!((u32_at(record, 32), u32_at(record, 36), u32_at(record, 40)), (40, 3, 2));
    assert_eq!((u16_at(record, 44), u16_at(record, 46), u32_at(record, 48), u32_at(record, 52)), (1, 32, BI_RGB, 24));
    assert_eq!((u32_at(record, 56), u32_at(record, 68)), (2835, 7));
    // A plain RGB section reports no masks; handle and offset are zero.
    assert_eq!((u32_at(record, 72), u32_at(record, 76), u32_at(record, 80)), (0, 0, 0));
    assert_eq!((u64_at(record, 88), u32_at(record, 96)), (0, 0));
}

#[test]
fn a_sixteen_bit_rgb_section_reports_the_five_five_five_bitfields() {
    let mut gdi = GdiManager::new();
    let section = gdi.create_dib_section(header(2, 2, 16, BI_RGB), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    let query = gdi.query_object(section, DIBSECTION_BYTES as i32 + 8, true).unwrap();
    let record = query.record();
    assert_eq!(u32_at(record, 48), BI_BITFIELDS);
    assert_eq!((u32_at(record, 72), u32_at(record, 76), u32_at(record, 80)), (0x7c00, 0x03e0, 0x001f));
}

#[test]
fn the_stock_bitmap_answers_one_monochrome_pixel_and_fonts_still_answer_logfont() {
    let gdi = GdiManager::new();
    let query = gdi.query_object(DEFAULT_BITMAP_HANDLE, BITMAP_BYTES as i32, true).unwrap();
    let record = query.record();
    assert_eq!((u32_at(record, 4), u32_at(record, 8), u32_at(record, 12)), (1, 1, 2));
    assert_eq!((u16_at(record, 16), u16_at(record, 18)), (1, 1));
    let font = gdi.query_object(super::super::super::DEFAULT_DC_FONT_HANDLE, -1, true).unwrap();
    assert_eq!(font.count, super::super::super::LOGFONTW_BYTES);
}
