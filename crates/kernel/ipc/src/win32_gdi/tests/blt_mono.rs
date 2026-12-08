//! Monochrome/colour conversion in context-to-context copies.
use crate::win32_gdi::*;

const TEXT: u32 = 0x0000_00ff;
const BACKGROUND: u32 = 0x0000_ff00;
const BUTTON_FACE: u32 = 0x00c0_c0c0;
const DARK: u32 = 0x0080_0000;
const LIGHT: u32 = 0x00f0_f0f0;
const WHITE: u32 = 0x00ff_ffff;

/// The context's colours are COLORREFs; the constants above are XRGB.
fn colors() -> SharedDcColors {
    SharedDcColors { brush: 0, text: colorref_xrgb(TEXT), background: colorref_xrgb(BACKGROUND), background_mode: 2, brush_origin: (0, 0) }
}

/// A monochrome bitmap read into a colour context paints its clear bits in
/// the destination's text colour and its set bits in its background colour.
#[test]
fn a_monochrome_source_takes_the_destination_text_and_background_colours() {
    let mut gdi = GdiManager::new();
    let mem = gdi.create_dc(1, 1).unwrap();
    let mask = gdi.create_bitmap(2, 1, 1, 1, Some(&[0b0100_0000, 0])).unwrap();
    gdi.select_bitmap(mem, mask).unwrap();
    let dst = gdi.create_dc(2, 1).unwrap();
    gdi.bit_blt(dst, 0, 0, 2, 1, mem, 0, 0, SRCCOPY, colors(), WHITE).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[TEXT, BACKGROUND]);
}

/// The masked-add sequence: a colour image copied into a monochrome mask sets
/// exactly the bits whose colour equals the source's background colour, dark
/// and light pixels alike clearing theirs.
#[test]
fn a_monochrome_destination_keys_on_the_source_background_colour() {
    let mut gdi = GdiManager::new();
    let src = gdi.create_dc(1, 1).unwrap();
    let image = gdi.create_bitmap(3, 1, 1, SURFACE_BITS_PER_PIXEL, None).unwrap();
    gdi.select_bitmap(src, image).unwrap();
    gdi.blit_pixels(src, 0, 0, 3, 1, 3, &[DARK, BUTTON_FACE, LIGHT]).unwrap();
    let dst = gdi.create_dc(1, 1).unwrap();
    let mask = gdi.create_bitmap(3, 1, 1, 1, None).unwrap();
    gdi.select_bitmap(dst, mask).unwrap();
    gdi.bit_blt(dst, 0, 0, 3, 1, src, 0, 0, SRCCOPY, colors(), BUTTON_FACE).unwrap();
    let bitmap = gdi.bitmap(mask).unwrap();
    assert_eq!((0..3).map(|x| bitmap.pixel(x, 0).unwrap()).collect::<alloc::vec::Vec<_>>(), [0, WHITE, 0]);
}

/// An A8R8G8B8 pixel keys on its whole word: the background colour with a
/// nonzero alpha byte clears its bit, so the masked add keeps its colour.
#[test]
fn a_background_coloured_pixel_with_alpha_clears_its_mask_bit() {
    let mut gdi = GdiManager::new();
    let src = gdi.create_dc(1, 1).unwrap();
    let image = gdi.create_bitmap(3, 1, 1, SURFACE_BITS_PER_PIXEL, None).unwrap();
    gdi.select_bitmap(src, image).unwrap();
    gdi.blit_pixels(src, 0, 0, 3, 1, 3, &[0xff65_4321, 0x0065_4321, 0x8765_4321]).unwrap();
    assert_eq!(gdi.bitmap(image).unwrap().pixel(0, 0), Some(0xff65_4321), "the source keeps its alpha byte");
    let dst = gdi.create_dc(1, 1).unwrap();
    let mask = gdi.create_bitmap(3, 1, 1, 1, None).unwrap();
    gdi.select_bitmap(dst, mask).unwrap();
    gdi.bit_blt(dst, 0, 0, 3, 1, src, 0, 0, SRCCOPY, colors(), colorref_xrgb(0x0065_4321)).unwrap();
    let bitmap = gdi.bitmap(mask).unwrap();
    assert_eq!((0..3).map(|x| bitmap.pixel(x, 0).unwrap()).collect::<alloc::vec::Vec<_>>(), [0, WHITE, 0]);
}

/// A monochrome DIB section carries its own table and converts through it.
#[test]
fn a_monochrome_section_resolves_through_its_own_table() {
    let mut gdi = GdiManager::new();
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&2i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&1i32.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&1u16.to_le_bytes());
    let header = DibHeader::parse(&bytes).unwrap();
    let table = [Rgb::from_xrgb(DARK), Rgb::from_xrgb(LIGHT)];
    let section = gdi.create_dib_section(header, DIB_RGB_COLORS, &table, [0; 3]).unwrap();
    gdi.put_dib_rows(section, &header, &table, [0; 3], &[0b0100_0000, 0, 0, 0], 0, 1).unwrap();
    let mem = gdi.create_dc(1, 1).unwrap();
    gdi.select_bitmap(mem, section).unwrap();
    let dst = gdi.create_dc(2, 1).unwrap();
    gdi.bit_blt(dst, 0, 0, 2, 1, mem, 0, 0, SRCCOPY, colors(), WHITE).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[DARK, LIGHT]);
}
