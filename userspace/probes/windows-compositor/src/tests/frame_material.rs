use super::*;

#[test]
fn gdi_black_shows_the_material_and_opaque_pixels_show_themselves() {
    assert_eq!(over(0x0000_0000, ACTIVE_MATERIAL), ACTIVE_MATERIAL);
    assert_eq!(over(0x0000_0000, INACTIVE_MATERIAL), INACTIVE_MATERIAL);
    assert_eq!(over(0xff12_3456, ACTIVE_MATERIAL), 0x0012_3456);
}

#[test]
fn clear_colour_adds_to_the_material_and_partial_alpha_blends() {
    // Premultiplied: alpha zero with colour adds, saturating per channel.
    assert_eq!(over(0x0010_2030, 0x0080_8080), 0x0090_a0b0);
    assert_eq!(over(0x00ff_0000, 0x0080_8080), 0x00ff_8080);
    // Half coverage of premultiplied black over white is mid grey.
    assert_eq!(over(0x8000_0000, 0x00ff_ffff), 0x007f_7f7f);
}

#[test]
fn only_pixels_inside_the_band_are_composed() {
    let band = ExtendedFrame::Band { left: 0, top: 2, right: 0, bottom: 0 };
    assert_eq!(shown(band, ACTIVE_MATERIAL, 3, 1, 8, 8, 0), ACTIVE_MATERIAL);
    assert_eq!(shown(band, ACTIVE_MATERIAL, 3, 2, 8, 8, 0), 0);
    assert_eq!(shown(ExtendedFrame::None, ACTIVE_MATERIAL, 0, 0, 8, 8, 0), 0);
    assert_eq!(shown(ExtendedFrame::Whole, INACTIVE_MATERIAL, 7, 7, 8, 8, 0), INACTIVE_MATERIAL);
}
