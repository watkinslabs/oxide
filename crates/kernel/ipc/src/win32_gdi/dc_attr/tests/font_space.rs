//! Font space of mirrored and scaled page transforms: magnitudes only, so a
//! mirrored context realizes and measures its font exactly as an unmirrored
//! one, and a 2:1 window extent realizes at half the logical size.
use super::super::{DcAttr, DeviceGeometry, GM_ADVANCED, MM_ANISOTROPIC, MM_ISOTROPIC};
use super::FontSpace;
use crate::win32_gdi::{Size, Xform};

const DEVICE: DeviceGeometry = DeviceGeometry { res: Size { cx: 1024, cy: 768 }, size: Size { cx: 270, cy: 203 } };

fn anisotropic(window: (i32, i32), viewport: (i32, i32)) -> DcAttr {
    let mut attr = DcAttr::new();
    attr.set_vis_rect(100, 100);
    assert!(attr.set_map_mode(MM_ANISOTROPIC, DEVICE));
    attr.page.wnd_ext = Size { cx: window.0, cy: window.1 };
    attr.page.vport_ext = Size { cx: viewport.0, cy: viewport.1 };
    attr.compute_xform_coefficients(DEVICE);
    attr
}

#[test]
fn a_mirrored_page_keeps_the_font_size_in_both_modes() {
    let mut attr = anisotropic((-1, -1), (1, 1));
    assert_eq!(attr.font_space(), Some(FontSpace::IDENTITY));
    attr.page.graphics_mode = GM_ADVANCED;
    assert_eq!(attr.font_space(), Some(FontSpace::IDENTITY));
    let space = attr.font_space().unwrap();
    assert_eq!((space.to_device(20), space.width_to_logical(7)), (Some(20), 7));
}

#[test]
fn an_x_only_mirror_keeps_the_font_space_in_advanced_mode() {
    let mut attr = anisotropic((-1, 1), (1, 1));
    attr.page.graphics_mode = GM_ADVANCED;
    assert_eq!(attr.font_space(), Some(FontSpace::IDENTITY));
}

#[test]
fn a_two_to_one_window_realizes_at_half_size_and_doubles_widths_back() {
    let mut attr = anisotropic((2, 2), (1, 1));
    attr.page.map_mode = MM_ISOTROPIC;
    let space = attr.font_space().unwrap();
    assert_eq!(space, FontSpace { device: 0.5, logical_x: 2.0 });
    // The product truncates toward zero.
    assert_eq!((space.to_device(-2048), space.to_device(21), space.to_device(-21)), (Some(-1024), Some(10), Some(-10)));
    assert_eq!(space.width_to_logical(-3), -6);
}

#[test]
fn compatible_mode_scales_by_the_vertical_page_scale_alone() {
    let attr = anisotropic((1, 2), (3, 1));
    assert_eq!(attr.font_space().unwrap().device, 0.5);
    assert_eq!(attr.font_space().unwrap().logical_x, f64::from(1.0f32 / 3.0));
}

#[test]
fn an_advanced_world_transform_the_glyphs_would_follow_has_no_font_space() {
    let mut attr = anisotropic((1, 1), (1, 1));
    attr.page.graphics_mode = GM_ADVANCED;
    let shear = Xform { m11: 1.0, m12: 0.5, m21: 0.0, m22: 1.0, dx: 0.0, dy: 0.0 };
    assert!(attr.modify_world_transform(Some(shear), super::super::MWT_SET));
    assert_eq!(attr.font_space(), None);
    let uneven = Xform { m11: 2.0, m12: 0.0, m21: 0.0, m22: 1.0, dx: 0.0, dy: 0.0 };
    assert!(attr.modify_world_transform(Some(uneven), super::super::MWT_SET));
    assert_eq!(attr.font_space(), None);
    let uniform = Xform { m11: 3.0, m12: 0.0, m21: 0.0, m22: 3.0, dx: 0.0, dy: 0.0 };
    assert!(attr.modify_world_transform(Some(uniform), super::super::MWT_SET));
    assert_eq!(attr.font_space().unwrap().device, 3.0);
}

#[test]
fn paired_advances_round_cumulative_positions_on_each_axis() {
    let attr = anisotropic((2, 1), (1, 2));
    let mut bytes: alloc::vec::Vec<u8> = [1i32, 2, 1, -1, 1, 0, 1, 1].into_iter()
        .flat_map(i32::to_le_bytes).collect();
    attr.map_text_advances(&mut bytes, true).unwrap();
    let expected: alloc::vec::Vec<u8> = [1i32, 4, 0, -2, 1, 0, 0, 2].into_iter()
        .flat_map(i32::to_le_bytes).collect();
    assert_eq!(bytes, expected);
}

#[test]
fn text_maps_the_clip_and_font_but_leaves_the_dc_position_logical() {
    use syscall::nt_native_gdi::{CLIPPED, LogicalFace, TextRequest, VERSION};
    let attr = anisotropic((1, 1), (2, 3));
    let run = TextRequest {
        version: VERSION, size: core::mem::size_of::<TextRequest>() as u32,
        dc: 1, x: 5, y: -6, flags: CLIPPED, count: 1, text: 1, advances: 0,
        rect: [4, -7, 20, 10], height: -12, width: 4, weight: 400, italic: 0,
        foreground: 0, background: 0xffffff, has_rect: 1, reserved: 0,
        background_mode: 2, alignment: 0, current_x: 7, current_y: 9,
        break_extra: 0, break_rem: 0, face: LogicalFace::NONE,
    };
    let (mapped, space) = attr.map_text_run(run).unwrap();
    assert_eq!((mapped.x, mapped.y, mapped.rect), (10, -18, [8, -21, 40, 30]));
    assert_eq!((mapped.height, mapped.width), (-36, 12));
    assert_eq!((mapped.current_x, mapped.current_y), (7, 9));
    assert_eq!(space.width_to_logical(36), 18);
}
