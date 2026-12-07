//! DC_ATTR record codec for the client-visible fields.
use super::*;
use syscall::nt_gdi_client::{dc, DC_ATTR_SIZE};

fn record(page: &PageAttr) -> [u8; DC_ATTR_SIZE] {
    let mut bytes = [0xa5u8; DC_ATTR_SIZE];
    page.encode_into(&mut bytes);
    bytes
}

#[test]
fn every_field_round_trips_through_its_record_offset() {
    let page = PageAttr { map_mode: 8, graphics_mode: 2, layout: 1, arc_direction: 2, rop_mode: 6, miter_limit: 4.5,
        wnd_org: Point { x: -3, y: 4 }, wnd_ext: Size { cx: 2710, cy: 2030 }, vport_org: Point { x: 7, y: -8 },
        vport_ext: Size { cx: 1024, cy: -768 }, virtual_res: Size { cx: 640, cy: 480 }, virtual_size: Size { cx: 160, cy: 120 }, save_level: 3 };
    let bytes = record(&page);
    assert_eq!(PageAttr::decode(&bytes), page);
    assert_eq!(u32::from_le_bytes(bytes[dc::MAP_MODE..dc::MAP_MODE + 4].try_into().unwrap()), 8);
    assert_eq!(u16::from_le_bytes(bytes[dc::ROP_MODE..dc::ROP_MODE + 2].try_into().unwrap()), 6);
    assert_eq!(i32::from_le_bytes(bytes[dc::VPORT_EXT + 4..dc::VPORT_EXT + 8].try_into().unwrap()), -768);
    // Fields outside the client-visible set are left alone.
    assert_eq!(bytes[dc::TEXT_COLOR], 0xa5);
    assert_eq!(bytes[dc::BACKGROUND_MODE], 0xa5);
}

#[test]
fn a_write_back_stores_only_the_fields_the_operation_changed() {
    let before = PageAttr::new();
    let mut after = before;
    after.map_mode = 2;
    after.wnd_ext = Size { cx: 2710, cy: 1 };
    let changes = after.changes(&before);
    let offsets: alloc::vec::Vec<usize> = changes.iter().map(|(at, _)| *at).collect();
    assert_eq!(offsets, [dc::MAP_MODE, dc::WND_EXT]);
    assert!(after.changes(&after).is_empty());
}

#[test]
fn only_unit_left_to_right_extents_are_a_translation() {
    let mut page = PageAttr::new();
    assert!(page.is_translation());
    page.map_mode = 8;
    page.wnd_org = Point { x: 5, y: 5 };
    assert!(page.is_translation(), "anisotropic with equal extents translates only");
    page.vport_ext = Size { cx: 2, cy: 1 };
    assert!(!page.is_translation());
    page.vport_ext = page.wnd_ext;
    page.layout = 1;
    assert!(!page.is_translation());
}
