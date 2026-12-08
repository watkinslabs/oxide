//! An icon frame built the way the client library builds one, then drawn by
//! the mask-then-image pass pair. The image rows arrive exactly as the
//! syscall boundary hands them over: a plain RGB header carries no masks.
use super::super::*;

const BACKGROUND: u32 = 0x00c8_d0d4;
const RED: u32 = 0x00ff_0000;
const GREEN: u32 = 0x0000_ff00;
const OPAQUE: u32 = 0xff00_0000;

fn colors() -> SharedDcColors { SharedDcColors { brush: 0, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) } }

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

/// Colour bitmap compatible with the display plus a monochrome mask, each
/// filled through a stretched image transfer from a scratch memory context.
/// Three pixels: opaque red, transparent, opaque green. # C: O(1)
fn icon_frame(gdi: &mut GdiManager) -> (u32, u32) {
    let display = gdi.create_display_dc(64, 64).unwrap();
    let scratch = gdi.create_dc(800, 600).unwrap();
    let whole = BltCoords { x: 0, y: 0, width: 3, height: 1 };
    let color = gdi.create_compatible_bitmap(display, 3, 1, 1, SURFACE_BITS_PER_PIXEL).unwrap();
    gdi.select_bitmap(scratch, color).unwrap();
    let bgra = [0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0xff, 0, 0xff];
    gdi.draw_dib(scratch, whole, whole, &header(3, 1, 32), &[], [0; 3], &bgra, 0, 1, SRCCOPY, colors(), COLORONCOLOR, None).unwrap();
    let mask = gdi.create_bitmap(3, 1, 1, 1, None).unwrap();
    gdi.select_bitmap(scratch, mask).unwrap();
    let table = [Rgb { red: 0, green: 0, blue: 0 }, Rgb { red: 0xff, green: 0xff, blue: 0xff }];
    let and_bits = [0b0100_0000u8, 0, 0, 0];
    gdi.draw_dib(scratch, whole, whole, &header(3, 1, 1), &table, [0; 3], &and_bits, 0, 1, SRCCOPY, colors(), COLORONCOLOR, None).unwrap();
    gdi.delete_object(scratch).unwrap();
    (color, mask)
}

#[test]
fn a_plain_rgb_colour_frame_shows_through_its_mask_instead_of_a_black_silhouette() {
    let mut gdi = GdiManager::new();
    let (color, mask) = icon_frame(&mut gdi);
    let dst = gdi.create_dc(3, 1).unwrap();
    gdi.blit_pixels(dst, 0, 0, 3, 1, 3, &[BACKGROUND; 3]).unwrap();
    let mem = gdi.create_dc(3, 1).unwrap();
    let whole = BltCoords { x: 0, y: 0, width: 3, height: 1 };
    gdi.select_bitmap(mem, mask).unwrap();
    gdi.stretch_blt(dst, whole, mem, whole, SRCAND, colors(), 0x00ff_ffff, COLORONCOLOR).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0, BACKGROUND, 0]);
    gdi.select_bitmap(mem, color).unwrap();
    gdi.stretch_blt(dst, whole, mem, whole, SRCINVERT, colors(), 0x00ff_ffff, COLORONCOLOR).unwrap();
    // The frame's opaque alpha bytes combine into the 32-bit surface word too.
    assert_eq!(gdi.pixels(dst).unwrap(), &[OPAQUE | RED, BACKGROUND, OPAQUE | GREEN]);
}

#[test]
fn only_a_bitfield_header_decodes_through_the_callers_masks() {
    let plain = header(1, 1, 16);
    let bits = [0x1f, 0x7c];
    // A plain sixteen-bit header is 5-5-5 whatever masks travel with it.
    assert_eq!(DibImage::new(&plain, &[], [0; 3], &bits).pixel(0, 0), Some(0x00ff_00ff));
    let mut fields = plain;
    fields.compression = BI_BITFIELDS;
    let rgb565 = [0xf800, 0x07e0, 0x001f];
    assert_eq!(DibImage::new(&fields, &[], rgb565, &[0x00, 0xf8]).pixel(0, 0), Some(0x00ff_0000));
}
