//! Ordinal admission and typed decode for the bitmap, blit and palette family.
use super::*;

#[test]
fn the_admission_table_is_sorted_and_names_every_ordinal_once() {
    for pair in ORDINALS.windows(2) { assert!(pair[0].0 < pair[1].0, "{:#x} then {:#x}", pair[0].0, pair[1].0); }
    assert_eq!(ORDINALS.len(), 40);
    for ordinal in [CREATE_DC_FROM_MEMORY, DESTROY_DC_FROM_MEMORY] {
        assert_eq!(argument_count(ordinal), Some(1));
        assert_eq!(decode(ordinal,&[]), None);
    }
    for (ordinal, count) in ORDINALS {
        assert_eq!(argument_count(*ordinal), Some(*count));
        assert!(*count <= MAX_ARGUMENTS);
    }
    assert_eq!(argument_count(0x1096), None);
    assert_eq!(argument_count(0), None);
}

#[test]
fn every_admitted_ordinal_decodes_from_a_full_argument_list() {
    let args = [1u64; MAX_ARGUMENTS];
    for (ordinal, _) in ORDINALS { assert!(decode(*ordinal, &args).is_some(), "{ordinal:#x}"); }
    assert_eq!(decode(0x1096, &args), None);
}

#[test]
fn a_short_argument_list_decodes_nothing() {
    let args = [1u64; 4];
    assert_eq!(decode(BIT_BLT, &args), None);
    assert_eq!(decode(SET_PIXEL, &args[..3]), None);
    assert_eq!(decode(SET_PIXEL, &args), decode(SET_PIXEL, &[1, 1, 1, 1]));
}

#[test]
fn blit_rectangles_take_their_windows_parameter_order() {
    let mut args = [0u64; MAX_ARGUMENTS];
    args[..9].copy_from_slice(&[7, 1, 2, 3, 4, 9, 5, 6, 0x00cc_0020]);
    assert_eq!(decode(BIT_BLT, &args), Some(Operation::BitBlt { dst: 7,
        dst_rect: Rect { x: 1, y: 2, width: 3, height: 4 }, src: 9, src_x: 5, src_y: 6, code: 0x00cc_0020 }));
    let mut stretch = [0u64; MAX_ARGUMENTS];
    stretch[..11].copy_from_slice(&[7, 1, 2, 3, 4, 9, 5, 6, 7, 8, 0x00cc_0020]);
    assert_eq!(decode(STRETCH_BLT, &stretch), Some(Operation::StretchBlt { dst: 7,
        dst_rect: Rect { x: 1, y: 2, width: 3, height: 4 }, src: 9,
        src_rect: Rect { x: 5, y: 6, width: 7, height: 8 }, code: 0x00cc_0020 }));
}

#[test]
fn negative_scalars_survive_the_register_halves_above_them() {
    let mut args = [0u64; MAX_ARGUMENTS];
    args[..4].copy_from_slice(&[7, 0xdead_0000_ffff_fffe, 0xbeef_0000_ffff_fffd, 0x00ff_0000]);
    assert_eq!(decode(SET_PIXEL, &args), Some(Operation::SetPixel { dc: 7, x: -2, y: -3, color: 0x00ff_0000 }));
}

#[test]
fn palette_calls_narrow_their_word_sized_arguments() {
    let args = [5u64, 0x1_0002, 0x1_0003, 9, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(decode(DO_PALETTE, &args), Some(Operation::DoPalette { handle: 5, start: 2, count: 3,
        entries: 9, function: 2, inbound: true }));
    let select = [7u64, 8, 0x1_0000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(decode(SELECT_PALETTE, &select), Some(Operation::SelectPalette { dc: 7, palette: 8, background: false }));
    let foreground = [7u64, 8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(decode(SELECT_PALETTE, &foreground), Some(Operation::SelectPalette { dc: 7, palette: 8, background: true }));
}

#[test]
fn calls_whose_arguments_the_owner_never_consults_decode_to_a_bare_operation() {
    let args = [1u64; MAX_ARGUMENTS];
    assert_eq!(decode(DRAW_STREAM, &args), Some(Operation::DrawStream));
    assert_eq!(decode(SET_MAGIC_COLORS, &args), Some(Operation::SetMagicColors));
    assert_eq!(decode(GET_SYSTEM_PALETTE_USE, &args), Some(Operation::GetSystemPaletteUse));
    assert_eq!(decode(CREATE_HALFTONE_PALETTE, &args), Some(Operation::CreateHalftonePalette));
}


/// The section handle and its DWORD offset both reach the owner: the bits
/// start that many bytes into the caller's section.
#[test]
fn create_dib_section_carries_the_section_and_its_offset() {
    assert_eq!(decode(CREATE_DIB_SECTION, &[0, 0x2c, 0xdead_0000_0001_0010, 0x7f00, 0, 40, 0, 0, 0x7f10]),
        Some(Operation::CreateDibSection { dc: 0, section: 0x2c, offset: 0x1_0010, info: 0x7f00, usage: 0, bits_out: 0x7f10 }));
    assert_eq!(decode(CREATE_DIB_SECTION, &[0, 0x2c, 0, 0x7f00, 0, 40, 0, 0]), None);
}

/// SetDIBits reaches the device call with the bitmap in its trailing handle
/// and no destination extents: the rows go to that bitmap, not onto the
/// context. A zero handle is the device call itself.
#[test]
fn set_dibits_names_its_bitmap_in_the_device_calls_trailing_handle() {
    let mut args = [0u64; MAX_ARGUMENTS];
    args[..16].copy_from_slice(&[7, 0, 0, 0, 0, 0, 0, 2, 16, 0x1000, 0x2000, 0, 0, 0, 0, 0x90]);
    assert_eq!(decode(SET_DIBITS_TO_DEVICE, &args), Some(Operation::SetDiBits { dc: 7, bitmap: 0x90, start: 2, lines: 16,
        bits: 0x1000, info: 0x2000, usage: 0 }));
    args[15] = 0;
    assert!(matches!(decode(SET_DIBITS_TO_DEVICE, &args), Some(Operation::SetDiBitsToDevice { dc: 7, start: 2, lines: 16, .. })));
}
