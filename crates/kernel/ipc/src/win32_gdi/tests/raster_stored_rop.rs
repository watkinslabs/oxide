//! Raster operations combine the destination's stored pixel words: every
//! stored bit takes part, including bits no colour channel names, and an
//! indexed destination combines table indices rather than colours.
use crate::win32_gdi::{DibHeader, GdiManager, Rgb, BI_RGB, BI_BITFIELDS, DIB_RGB_COLORS};

/// The destination-only inversion, whose truth table ignores pattern and source.
const DSTINVERT: u32 = 0x0055_0009;
const R2_NOT: u32 = 6;
const R2_WHITE: u32 = 16;

fn header(width: i32, height: i32, bit_count: u16, compression: u32) -> DibHeader {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&width.to_le_bytes());
    bytes[8..12].copy_from_slice(&height.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&bit_count.to_le_bytes());
    bytes[16..20].copy_from_slice(&compression.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

/// A zeroed section selected into a fresh memory context.
fn section(gdi: &mut GdiManager, bit_count: u16, compression: u32, table: &[Rgb], masks: [u32; 3]) -> (u32, u32) {
    let dc = gdi.create_dc(1, 1).unwrap();
    let handle = gdi.create_dib_section(header(4, 1, bit_count, compression), DIB_RGB_COLORS, table, masks).unwrap();
    gdi.select_bitmap(dc, handle).unwrap();
    (dc, handle)
}

fn bits(gdi: &GdiManager, handle: u32) -> alloc::vec::Vec<u8> { gdi.bitmap(handle).unwrap().bits().to_vec() }

#[test]
fn an_inverting_pattern_operation_flips_the_unused_sixteen_bit_word_bit() {
    let mut gdi = GdiManager::new();
    let (dc, handle) = section(&mut gdi, 16, BI_RGB, &[], [0; 3]);
    gdi.pat_blt(dc, 0, 0, 4, 1, DSTINVERT).unwrap();
    assert_eq!(&bits(&gdi, handle)[..8], &[0xff; 8]);
}

#[test]
fn an_inverting_pattern_operation_flips_the_byte_a_masked_word_leaves_unnamed() {
    let mut gdi = GdiManager::new();
    let (dc, handle) = section(&mut gdi, 32, BI_BITFIELDS, &[], [0xff, 0xff00, 0xff_0000]);
    gdi.pat_blt(dc, 0, 0, 4, 1, DSTINVERT).unwrap();
    assert_eq!(&bits(&gdi, handle)[..16], &[0xff; 16]);
}

#[test]
fn an_indexed_destination_inverts_its_table_index_not_its_colour() {
    let table = [Rgb { red: 0xff, green: 0xff, blue: 0xff }, Rgb::default(), Rgb { red: 0xff, green: 0, blue: 0 },
        Rgb { red: 0, green: 0xff, blue: 0 }, Rgb { red: 0, green: 0, blue: 0xff }];
    let mut gdi = GdiManager::new();
    let (dc, handle) = section(&mut gdi, 8, BI_RGB, &table, [0; 3]);
    gdi.pat_blt(dc, 0, 0, 4, 1, DSTINVERT).unwrap();
    // Index 0 (white) inverts to index 255, not to the entry nearest black.
    assert_eq!(&bits(&gdi, handle)[..4], &[0xff; 4]);
}

#[test]
fn a_binary_pen_operation_reaches_the_alpha_byte_of_a_thirty_two_bit_word() {
    let mut gdi = GdiManager::new();
    let (dc, handle) = section(&mut gdi, 32, BI_RGB, &[], [0; 3]);
    gdi.set_rop2(dc, R2_NOT).unwrap();
    gdi.set_text_position(dc, (0, 0)).unwrap();
    gdi.pen_line_to(dc, (2, 0), None).unwrap();
    gdi.set_rop2(dc, R2_WHITE).unwrap();
    gdi.set_text_position(dc, (2, 0)).unwrap();
    gdi.pen_line_to(dc, (4, 0), None).unwrap();
    assert_eq!(&bits(&gdi, handle)[..16], &[0xff; 16]);
}

#[test]
fn a_copy_between_one_storage_format_moves_stored_values_unconverted() {
    use crate::win32_gdi::{SharedDcColors, SRCCOPY};
    let colors = SharedDcColors { brush: 0, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) };
    let table = [Rgb { red: 0xff, green: 0xff, blue: 0xff }, Rgb::default()];
    for (bit_count, compression, table, masks, fill) in [
        (16, BI_RGB, &[][..], [0; 3], 0xcc), (32, BI_BITFIELDS, &[][..], [0x3ff0_0000, 0x000f_fc00, 0x0000_03ff], 0xcc),
        (8, BI_RGB, &table[..], [0; 3], 0xcc)] {
        let mut gdi = GdiManager::new();
        let (dc, handle) = section(&mut gdi, bit_count, compression, table, masks);
        let stride = gdi.bitmap(handle).unwrap().stride() as usize;
        gdi.bitmap_mut(handle).unwrap().storage_mut().0[..stride].fill(fill);
        // An overlapping self-copy one pixel right keeps every stored bit.
        gdi.bit_blt(dc, 1, 0, 3, 1, dc, 0, 0, SRCCOPY, colors, 0x00ff_ffff).unwrap();
        assert!(bits(&gdi, handle)[..stride].iter().all(|byte| *byte == fill), "{bit_count}");
    }
}
