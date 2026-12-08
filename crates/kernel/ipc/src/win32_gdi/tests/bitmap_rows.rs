//! Stored row order: a section keeps its declared orientation, so the bytes
//! the process reads through its bits pointer match the header, and every GDI
//! reader and writer addresses rows through that one layout.
use super::*;
use super::super::Rect;
use alloc::vec;

const WHITE: u32 = 0x00ff_ffff;
const RED: u32 = 0x00ff_0000;

fn header(width: i32, height: i32, bit_count: u16) -> DibHeader {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&INFO_HEADER_BYTES.to_le_bytes());
    bytes[4..8].copy_from_slice(&width.to_le_bytes());
    bytes[8..12].copy_from_slice(&height.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&bit_count.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

fn word(bits: &[u8], at: usize) -> u32 { u32::from_le_bytes([bits[at], bits[at + 1], bits[at + 2], bits[at + 3]]) }

#[test]
fn a_bottom_up_section_stores_its_top_row_last_and_a_top_down_one_first() {
    let mut gdi = GdiManager::new();
    let up = gdi.create_dib_section(header(2, 3, 32), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    let down = gdi.create_dib_section(header(2, -3, 32), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    for handle in [up, down] { gdi.bitmap_mut(handle).unwrap().put_pixel(0, 0, RED).unwrap(); }
    // Stride is eight bytes: the bottom-up top-left pixel is the third stored row.
    assert_eq!(word(gdi.bitmap(up).unwrap().bits(), 16), RED);
    assert_eq!(word(gdi.bitmap(up).unwrap().bits(), 0), 0);
    assert_eq!(word(gdi.bitmap(down).unwrap().bits(), 0), RED);
    assert_eq!(gdi.bitmap(up).unwrap().pixel(0, 0), Some(RED));
}

#[test]
fn drawing_into_a_selected_bottom_up_section_reaches_its_last_stored_row() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1, 1).unwrap();
    let section = gdi.create_dib_section(header(2, 2, 32), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    gdi.select_bitmap(dc, section).unwrap();
    gdi.raster_fill_rect(dc, Rect { left: 0, top: 0, right: 2, bottom: 1 }, WHITE).unwrap();
    let bits = gdi.bitmap(section).unwrap().bits();
    assert_eq!((word(bits, 0), word(bits, 4)), (0, 0));
    assert_eq!((word(bits, 8), word(bits, 12)), (WHITE, WHITE));
    // A context-to-context read sees the same top row.
    let (_, _, pixels) = gdi.dc_pixel_snapshot(dc).unwrap();
    assert_eq!(&pixels[..], &[WHITE, WHITE, 0, 0]);
}

#[test]
fn image_rows_in_the_sections_own_order_store_byte_for_byte() {
    let mut gdi = GdiManager::new();
    let image = header(1, 2, 32);
    let section = gdi.create_dib_section(image, DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    // Caller bytes: bottom row red, top row white.
    let mut source = vec![0u8; 8];
    source[0..4].copy_from_slice(&RED.to_le_bytes());
    source[4..8].copy_from_slice(&WHITE.to_le_bytes());
    gdi.put_dib_rows(section, &image, &[], [0; 3], &source, 0, 2).unwrap();
    assert_eq!(gdi.bitmap(section).unwrap().bits(), &source[..]);
    // Read back top-down: the first output row is the top row.
    let mut out = vec![0u8; 8];
    gdi.take_dib_rows(section, &header(1, -2, 32), &[], [0; 3], &mut out, 0, 2).unwrap();
    assert_eq!((word(&out, 0), word(&out, 4)), (WHITE, RED));
}

#[test]
fn bitmap_bits_answer_the_top_row_first_whatever_the_stored_order() {
    let mut gdi = GdiManager::new();
    let section = gdi.create_dib_section(header(1, 2, 32), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    gdi.bitmap_mut(section).unwrap().put_pixel(0, 0, RED).unwrap();
    let mut out = [0u8; 8];
    assert_eq!(gdi.get_bitmap_bits(section, 8, &mut out), Ok(8));
    assert_eq!((word(&out, 0), word(&out, 4)), (RED, 0));
    let mut top_white = [0u8; 8];
    top_white[0..4].copy_from_slice(&WHITE.to_le_bytes());
    gdi.set_bitmap_bits(section, 8, &top_white).unwrap();
    assert_eq!(word(gdi.bitmap(section).unwrap().bits(), 4), WHITE);
}

#[test]
fn a_pattern_taken_from_a_bottom_up_section_keeps_its_top_row_on_top() {
    let mut gdi = GdiManager::new();
    let section = gdi.create_dib_section(header(1, 2, 32), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    gdi.bitmap_mut(section).unwrap().put_pixel(0, 0, RED).unwrap();
    let pattern = gdi.bitmap_pattern(section).unwrap();
    assert_eq!((pattern.pixel(0, 0, 0, 0), pattern.pixel(0, 1, 0, 0)), (Some(RED), Some(0)));
    let copy = gdi.copy_bitmap(section).unwrap();
    assert_eq!(gdi.bitmap(copy).unwrap().pixel(0, 0), Some(RED));
}

#[test]
fn a_palette_index_pattern_keeps_the_packed_dibs_row_order() {
    // 8-bit 1x2 bottom-up: stored row 0 (bottom) is index 1, row 1 (top) index 0.
    let bits = [1u8, 0, 0, 0, 0, 0, 0, 0];
    let pattern = BitmapPattern::from_pal_dib(&header(1, 2, 8), &[0, 1], &bits).unwrap();
    let table = [super::super::PaletteEntry { red: 0, green: 0, blue: 0, flags: 0 },
        super::super::PaletteEntry { red: 0xff, green: 0, blue: 0, flags: 0 }];
    let real = pattern.through_palette(&table).unwrap();
    assert_eq!((real.pixel(0, 0, 0, 0), real.pixel(0, 1, 0, 0)), (Some(0), Some(RED)));
}
