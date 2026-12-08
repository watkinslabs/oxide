//! A toolbar image list entry built the way the client library builds one: a
//! thirty-two bit bitfield resource with an alpha channel is loaded into a
//! plain-RGB section through an image transfer under the halftone stretch
//! mode, masked against the button face, read back, premultiplied and alpha
//! blended onto the toolbar.
use super::super::*;

const FACE: u32 = 0x00f0_f0f0;
const TOOLBAR: u32 = 0x00f5_f5f5;
const CLEAR: u32 = 0x0000_0000;
const HALF: u32 = 0x653a_7405;
const GREEN: u32 = 0xff3a_7304;
const RGB_MASK: u32 = 0x00ff_ffff;
/// `dest & ~src`, the code that removes the masked background from the image.
const NOTSRCAND: u32 = 0x0022_0326;
const V4_HEADER_BYTES: u32 = 108;
const MASKS: [u32; 3] = [0x00ff_0000, 0x0000_ff00, 0x0000_00ff];

fn colors() -> SharedDcColors { SharedDcColors { brush: 0, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) } }

fn header(size: u32, width: i32, height: i32, compression: u32) -> DibHeader {
    let mut bytes = [0u8; V4_HEADER_BYTES as usize];
    bytes[0..4].copy_from_slice(&size.to_le_bytes());
    bytes[4..8].copy_from_slice(&width.to_le_bytes());
    bytes[8..12].copy_from_slice(&height.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&32u16.to_le_bytes());
    bytes[16..20].copy_from_slice(&compression.to_le_bytes());
    DibHeader::parse(&bytes).unwrap()
}

/// Section loaded through the halftone transfer, then masked against the
/// button face as the masked add does. Answers the section. # C: O(1)
fn masked_entry(gdi: &mut GdiManager, image: &[u32]) -> u32 {
    let width = image.len() as i32;
    let whole = BltCoords { x: 0, y: 0, width, height: 1 };
    let resource = header(V4_HEADER_BYTES, width, 1, BI_BITFIELDS);
    let section = gdi.create_dib_section(header(V4_HEADER_BYTES, width, 1, BI_RGB), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    let load = gdi.create_dc(64, 64).unwrap();
    gdi.select_bitmap(load, section).unwrap();
    let bits: alloc::vec::Vec<u8> = image.iter().flat_map(|pixel| pixel.to_le_bytes()).collect();
    gdi.draw_dib(load, whole, whole, &resource, &[], MASKS, &bits, 0, 1, SRCCOPY, colors(), HALFTONE, None).unwrap();
    let mask = gdi.create_bitmap(width, 1, 1, 1, None).unwrap();
    let mask_dc = gdi.create_dc(64, 64).unwrap();
    gdi.select_bitmap(mask_dc, mask).unwrap();
    gdi.bit_blt(mask_dc, 0, 0, width, 1, load, 0, 0, SRCCOPY, colors(), FACE).unwrap();
    gdi.bit_blt(load, 0, 0, width, 1, mask_dc, 0, 0, NOTSRCAND, colors(), 0x00ff_ffff).unwrap();
    section
}

/// Read the entry back as top-down plain RGB rows. # C: O(width)
fn read_back(gdi: &GdiManager, section: u32, width: i32) -> alloc::vec::Vec<u32> {
    let rows = header(INFO_HEADER_BYTES, width, -1, BI_RGB);
    let mut out = alloc::vec![0u8; width as usize * 4];
    gdi.take_dib_rows(section, &rows, &[], [0; 3], &mut out, 0, 1).unwrap();
    out.chunks(4).map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]])).collect()
}

#[test]
fn a_halftone_transfer_at_unit_scale_keeps_the_resource_alpha_channel() {
    let mut gdi = GdiManager::new();
    let image = [CLEAR, HALF, GREEN];
    let section = masked_entry(&mut gdi, &image);
    assert_eq!(read_back(&gdi, section, 3), image);
}

#[test]
fn an_alpha_toolbar_entry_blends_over_the_toolbar_instead_of_a_black_square() {
    let mut gdi = GdiManager::new();
    let image = [CLEAR, HALF, GREEN];
    let section = masked_entry(&mut gdi, &image);
    let stored = read_back(&gdi, section, 3);
    let premultiplied: alloc::vec::Vec<u32> = stored.iter().map(|pixel| {
        let alpha = pixel >> 24;
        let channel = |shift: u32| (((pixel >> shift) & 0xff) * alpha / 255) << shift;
        (pixel & 0xff00_0000) | channel(16) | channel(8) | channel(0)
    }).collect();
    let blend_dc = gdi.create_dc(3, 1).unwrap();
    let blend = gdi.create_dib_section(header(INFO_HEADER_BYTES, 3, 1, BI_RGB), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    gdi.select_bitmap(blend_dc, blend).unwrap();
    gdi.blit_pixels(blend_dc, 0, 0, 3, 1, 3, &premultiplied).unwrap();
    let toolbar = gdi.create_display_dc(3, 1).unwrap();
    gdi.blit_pixels(toolbar, 0, 0, 3, 1, 3, &[TOOLBAR; 3]).unwrap();
    let whole = BltCoords { x: 0, y: 0, width: 3, height: 1 };
    let func = BlendFunction { op: AC_SRC_OVER, flags: 0, source_constant_alpha: 255, alpha_format: AC_SRC_ALPHA };
    gdi.alpha_blend(toolbar, whole, blend_dc, whole, func).unwrap();
    let shown: alloc::vec::Vec<u32> = gdi.pixels(toolbar).unwrap().iter().map(|pixel| pixel & RGB_MASK).collect();
    assert_eq!(shown[0], TOOLBAR);
    assert_ne!(shown[1], CLEAR);
    assert_eq!(shown[2], GREEN & RGB_MASK);
}

#[test]
fn the_background_key_compares_the_whole_word_of_an_alpha_source() {
    let mut gdi = GdiManager::new();
    let image = [0xff00_0000 | FACE, GREEN];
    let section = gdi.create_dib_section(header(INFO_HEADER_BYTES, 2, 1, BI_RGB), DIB_RGB_COLORS, &[], [0; 3]).unwrap();
    let src = gdi.create_dc(64, 64).unwrap();
    gdi.select_bitmap(src, section).unwrap();
    gdi.blit_pixels(src, 0, 0, 2, 1, 2, &image).unwrap();
    let mask = gdi.create_bitmap(2, 1, 1, 1, None).unwrap();
    let mask_dc = gdi.create_dc(64, 64).unwrap();
    gdi.select_bitmap(mask_dc, mask).unwrap();
    gdi.bit_blt(mask_dc, 0, 0, 2, 1, src, 0, 0, SRCCOPY, colors(), FACE).unwrap();
    // The key carries a zero alpha byte, so a face-coloured pixel with alpha
    // clears its mask bit: a masked add keeps an alpha image's colours.
    assert_eq!(gdi.bitmap(mask).unwrap().bits()[0] & 0xc0, 0x00);
    gdi.blit_pixels(src, 0, 0, 2, 1, 2, &[FACE, GREEN]).unwrap();
    gdi.bit_blt(mask_dc, 0, 0, 2, 1, src, 0, 0, SRCCOPY, colors(), FACE).unwrap();
    assert_eq!(gdi.bitmap(mask).unwrap().bits()[0] & 0xc0, 0x80, "an opaque-word face pixel still keys");
}
