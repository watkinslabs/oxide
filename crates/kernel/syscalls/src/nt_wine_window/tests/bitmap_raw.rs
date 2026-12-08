use super::*;

#[test]
fn create_bitmap_takes_five_windows_scalars_and_ignores_register_high_halves() {
    assert_eq!(decode(CREATE_BITMAP, &[0xdead_0000_0000_0008, 0x8, 1, 1, 0x7fff_0000]),
        Some(Operation::CreateBitmap { width: 8, height: 8, planes: 1, bpp: 1, bits: 0x7fff_0000 }));
    // A negative extent survives the 32-bit narrowing as a negative extent.
    assert_eq!(decode(CREATE_BITMAP, &[0xffff_fff8, 4, 1, 32, 0]),
        Some(Operation::CreateBitmap { width: -8, height: 4, planes: 1, bpp: 32, bits: 0 }));
    assert_eq!(decode(CREATE_BITMAP, &[8, 8, 1, 1]), None);
}

#[test]
fn pattern_brush_names_one_bitmap_and_open_dc_turns_on_the_display_flag() {
    assert_eq!(decode(CREATE_PATTERN_BRUSH, &[0x9_0040, 0, 0]), Some(Operation::CreatePatternBrush { bitmap: 0x9_0040 }));
    assert_eq!(decode(CREATE_PATTERN_BRUSH, &[0x9_0040, 0]), None);
    assert_eq!(decode(OPEN_DC_W, &[0, 0, 0, 0, 1]), Some(Operation::OpenDisplayDc));
    assert_eq!(decode(OPEN_DC_W, &[0x7fff_0000, 0, 0, 0, 1]), Some(Operation::OpenDisplayDc));
    // Without the display flag the call needs a printer or metafile driver.
    assert_eq!(decode(OPEN_DC_W, &[0, 0, 0, 0, 0]), Some(Operation::NoDriverDc));
    assert_eq!(decode(OPEN_DC_W, &[0, 0, 0, 0]), None);
}

#[test]
fn unrelated_ordinals_are_not_claimed_here() {
    for ordinal in [0x10a6, 0x10a8, 0x10b8, 0x10ba, 0x1245, 0x1247, 0x10bf] {
        assert_eq!(decode(ordinal, &[0; 6]), None, "ordinal {ordinal:#x}");
    }
}

#[test]
fn caller_bits_are_measured_at_the_16_bit_aligned_row_stride() {
    // Eight monochrome rows of two bytes, not the four-byte stored stride.
    assert_eq!(caller_bits_len(8, 8, 1, 1, 0x1000), Some(16));
    assert_eq!(caller_bits_len(-8, -8, 1, 1, 0x1000), Some(16));
    assert_eq!(caller_bits_len(1, 1, 1, 32, 0x1000), Some(4));
    assert_eq!(caller_bits_len(3, 2, 1, 24, 0x1000), Some(20));
    // A rounded-up depth measures at the depth actually stored.
    assert_eq!(caller_bits_len(8, 1, 1, 5, 0x1000), Some(8));
}

#[test]
fn no_bits_are_fetched_without_a_pointer_or_for_an_inadmissible_request() {
    assert_eq!(caller_bits_len(8, 8, 1, 1, 0), None);
    assert_eq!(caller_bits_len(8, 8, 2, 1, 0x1000), None);
    assert_eq!(caller_bits_len(8, 8, 1, 33, 0x1000), None);
    assert_eq!(caller_bits_len(i32::MIN, 8, 1, 1, 0x1000), None);
    assert_eq!(caller_bits_len(0x7ff_ffff, 0x7ff_ffff, 1, 32, 0x1000), None);
}

/// The colour-icon sequence user32 runs: a bitmap compatible with the display
/// context, selected into a fresh memory context, filled by a 32-bit image
/// transfer. The display open must hand back a context whose compatible
/// bitmap carries the device depth, so the colour survives the transfer.
#[test]
fn a_display_open_yields_device_depth_compatible_bitmaps_that_keep_icon_colour() {
    use ipc::win32_gdi::{BltCoords, DibHeader, GdiManager, SharedDcColors, COLORONCOLOR, SRCCOPY, SURFACE_BITS_PER_PIXEL};
    let mut gdi = GdiManager::new();
    let display = OPEN_DISPLAY_DC(&mut gdi, 64, 64).unwrap();
    let color = gdi.create_compatible_bitmap(display, 2, 1, 1, SURFACE_BITS_PER_PIXEL).unwrap();
    assert_eq!(gdi.bitmap(color).unwrap().bpp, SURFACE_BITS_PER_PIXEL);
    // A display context selects no bitmap; only a memory context does.
    assert!(gdi.select_bitmap(display, color).is_err());
    let scratch = gdi.create_dc(1, 1).unwrap();
    gdi.select_bitmap(scratch, color).unwrap();
    let mut bytes = [0u8; 40];
    bytes[0..4].copy_from_slice(&40u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&2i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&1i32.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&32u16.to_le_bytes());
    let header = DibHeader::parse(&bytes).unwrap();
    // Two dark-but-not-black pixels: amber and teal, stored blue-green-red-alpha.
    let bgra = [0x00, 0x80, 0xc0, 0xff, 0x80, 0x80, 0x00, 0xff];
    let whole = BltCoords { x: 0, y: 0, width: 2, height: 1 };
    let colors = SharedDcColors { brush: 0, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) };
    gdi.draw_dib(scratch, whole, whole, &header, &[], [0; 3], &bgra, 0, 1, SRCCOPY, colors, COLORONCOLOR, None).unwrap();
    let bitmap = gdi.bitmap(color).unwrap();
    assert_eq!(bitmap.pixel(0, 0).map(|pixel| pixel & 0x00ff_ffff), Some(0x00c0_8000));
    assert_eq!(bitmap.pixel(1, 0).map(|pixel| pixel & 0x00ff_ffff), Some(0x0000_8080));
}
