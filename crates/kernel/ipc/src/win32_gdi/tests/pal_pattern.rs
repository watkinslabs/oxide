//! `DIB_PAL_COLORS` pattern brushes: palette indices resolve through the
//! palette selected where the brush paints, at every paint.
use super::super::*;
use super::super::super::{PaletteEntry, PALETTE_VERSION};

const PATCOPY: u32 = 0x00f0_0021;

/// An 8-bit, 2x2 bottom-up packed DIB header.
fn header() -> DibHeader {
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&2i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&2i32.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&8u16.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

fn gray_palette(gdi: &mut GdiManager, scale: u8) -> u32 {
    let entries: alloc::vec::Vec<PaletteEntry> = (0..=255u8)
        .map(|i| PaletteEntry { red: i.wrapping_mul(scale), green: i, blue: i, flags: 0 }).collect();
    gdi.create_palette(PALETTE_VERSION, &entries).unwrap()
}

#[test]
fn palette_index_pattern_follows_the_selected_palette() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 2).unwrap();
    // Colour-table slot i names palette entry 255 - i; bits are table slots,
    // rows bottom-up: the top row holds slots 2 and 3.
    let indices: alloc::vec::Vec<u16> = (0..256u16).map(|i| 255 - i).collect();
    let bits = [0u8, 1, 0, 0, 2, 3, 0, 0];
    let brush = gdi.create_pal_dib_pattern_brush(&header(), &indices, &bits, 0x1000).unwrap();
    gdi.select_brush(dc, brush).unwrap();
    let first = gray_palette(&mut gdi, 1);
    gdi.select_palette(dc, first, false).unwrap();
    gdi.pat_blt(dc, 0, 0, 2, 2, PATCOPY).unwrap();
    assert_eq!(gdi.pixels(dc).unwrap(), &[0xfdfdfd, 0xfcfcfc, 0xffffff, 0xfefefe]);
    let second = gray_palette(&mut gdi, 3);
    gdi.select_palette(dc, second, false).unwrap();
    gdi.pat_blt(dc, 0, 0, 2, 2, PATCOPY).unwrap();
    assert_eq!(gdi.pixels(dc).unwrap(), &[0xf7fdfd, 0xf4fcfc, 0xfdffff, 0xfafefe]);
}

#[test]
fn an_index_past_the_palette_wraps_modulo_its_size() {
    let pattern = BitmapPattern::from_pal_dib(&header(), &[5, 2], &[0, 1, 0, 0, 1, 0, 0, 0]).unwrap();
    let entries = [PaletteEntry { red: 1, green: 0, blue: 0, flags: 0 }, PaletteEntry { red: 2, green: 0, blue: 0, flags: 0 }];
    let resolved = pattern.through_palette(&entries).unwrap();
    assert_eq!([resolved.pixel(0, 0, 0, 0), resolved.pixel(1, 0, 0, 0), resolved.pixel(0, 1, 0, 0), resolved.pixel(1, 1, 0, 0)],
        [Some(0x010000), Some(0x020000), Some(0x020000), Some(0x010000)]);
}
