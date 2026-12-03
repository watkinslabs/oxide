//! Icon images read back for the display: alpha from the colour rows when any
//! pixel has it, else from the AND mask, rows top down.
use super::super::*;

fn header(width: i32, height: i32, bit_count: u16) -> DibHeader {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&width.to_le_bytes());
    bytes[8..12].copy_from_slice(&height.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&bit_count.to_le_bytes());
    bytes[16..20].copy_from_slice(&BI_RGB.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

const TABLE: [Rgb; 2] = [Rgb { red: 0, green: 0, blue: 0 }, Rgb { red: 0xff, green: 0xff, blue: 0xff }];

/// A 2x2 icon: colour rows given bottom up as BGRA, mask rows bottom up.
fn icon(gdi: &mut GdiManager, bgra: &[u8; 16], mask_rows: [u8; 2]) -> (u32, u32) {
    let color = gdi.create_dib_section(header(2, 2, 32), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    gdi.put_dib_rows(color, &header(2, 2, 32), &[], [0; 3], bgra, 0, 2).unwrap();
    let mask = gdi.create_bitmap(2, 2, 1, 1, None).unwrap();
    let bits = [mask_rows[0], 0, 0, 0, mask_rows[1], 0, 0, 0];
    gdi.put_dib_rows(mask, &header(2, 2, 1), &TABLE, [0; 3], &bits, 0, 2).unwrap();
    (color, mask)
}

#[test]
fn an_icon_without_alpha_takes_opacity_from_its_mask_top_row_first() {
    let mut gdi = GdiManager::new();
    // Bottom row: blue, green; top row: red, white. Mask: bottom row clear,
    // top row's second pixel transparent.
    let bgra = [0xff, 0, 0, 0, 0, 0xff, 0, 0, 0, 0, 0xff, 0, 0xff, 0xff, 0xff, 0];
    let (color, mask) = icon(&mut gdi, &bgra, [0, 0b0100_0000]);
    let (width, height, argb) = gdi.icon_argb(color, mask).unwrap();
    assert_eq!((width, height), (2, 2));
    assert_eq!(argb, alloc::vec![0xffff_0000, 0x00ff_ffff, 0xff00_00ff, 0xff00_ff00]);
}

#[test]
fn an_icon_with_alpha_keeps_its_own_and_ignores_the_mask() {
    let mut gdi = GdiManager::new();
    let bgra = [0xff, 0, 0, 0x80, 0, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0x40];
    let (color, mask) = icon(&mut gdi, &bgra, [0xc0, 0xc0]);
    let (_, _, argb) = gdi.icon_argb(color, mask).unwrap();
    assert_eq!(argb, alloc::vec![0xffff_0000, 0x40ff_ffff, 0x8000_00ff, 0x0000_ff00]);
}

#[test]
fn a_missing_colour_bitmap_yields_no_image() {
    let gdi = GdiManager::new();
    assert!(gdi.icon_argb(0x1234, 0x1235).is_err());
}
