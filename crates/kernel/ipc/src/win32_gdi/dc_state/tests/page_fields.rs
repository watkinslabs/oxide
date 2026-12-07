//! Client-visible DC fields set through the owner: the GetAndSetDCDword
//! mapping, graphics and raster-operation methods, and an imported record
//! driving the mapping and the bounds read-back.
use super::*;
use crate::win32_gdi::{DeviceGeometry, PageAttr, Point, Rect, Size, GM_ADVANCED, GM_COMPATIBLE, LP_TO_DP,
    MM_ANISOTROPIC, MM_LOMETRIC, MM_TEXT, R2_COPYPEN};

const DEVICE: DeviceGeometry = DeviceGeometry { res: Size { cx: 1024, cy: 768 }, size: Size { cx: 271, cy: 203 } };

fn context() -> (GdiManager, u32) {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1024, 768).unwrap();
    (gdi, dc)
}

#[test]
fn set_map_mode_reports_the_previous_mode_and_sets_the_extents() {
    let (mut gdi, dc) = context();
    assert_eq!(gdi.set_map_mode(dc, MM_LOMETRIC, DEVICE), Ok(MM_TEXT));
    let page = gdi.page_attr(dc).unwrap();
    assert_eq!(page.map_mode, MM_LOMETRIC);
    assert_eq!(page.wnd_ext, Size { cx: 2710, cy: 2030 });
    assert_eq!(page.vport_ext, Size { cx: 1024, cy: -768 });
    let mut point = [Point { x: 1000, y: 1000 }];
    gdi.transform_points(dc, LP_TO_DP, &mut point).unwrap();
    assert_eq!(point[0], Point { x: 378, y: -378 });
    assert_eq!(gdi.set_map_mode(dc, MM_TEXT, DEVICE), Ok(MM_LOMETRIC));
    assert_eq!(gdi.page_attr(dc).unwrap().vport_ext, Size { cx: 1, cy: 1 });
    // An unknown mode changes nothing and answers the mode in force.
    assert_eq!(gdi.set_map_mode(dc, 99, DEVICE), Err((MM_TEXT, GdiError::InvalidDimensions)));
    assert_eq!(gdi.set_map_mode(99, MM_TEXT, DEVICE).map_err(|error| error.1), Err(GdiError::NoSuchObject));
}

#[test]
fn set_graphics_mode_admits_only_compatible_and_advanced() {
    let (mut gdi, dc) = context();
    assert_eq!(gdi.set_graphics_mode(dc, GM_ADVANCED), Ok(GM_COMPATIBLE));
    assert_eq!(gdi.set_graphics_mode(dc, GM_ADVANCED), Ok(GM_ADVANCED));
    for invalid in [0, 3, u32::MAX] { assert_eq!(gdi.set_graphics_mode(dc, invalid), Err((GM_ADVANCED, GdiError::InvalidDimensions))); }
    assert_eq!(gdi.set_graphics_mode(dc, GM_COMPATIBLE), Ok(GM_ADVANCED));
}

#[test]
fn set_rop2_stores_the_value_given() {
    let (mut gdi, dc) = context();
    assert_eq!(gdi.set_rop2(dc, 6), Ok(R2_COPYPEN));
    assert_eq!(gdi.set_rop2(dc, R2_COPYPEN), Ok(6));
    assert_eq!(gdi.pen_raster_state(dc).unwrap().rop, R2_COPYPEN as u16);
}

/// The client writes its extents into its record, then asks for the mapping
/// to be recomputed: the recomputation reads the imported record, and the
/// accumulated bounds read back through that mapping.
#[test]
fn an_imported_record_drives_the_mapping_and_the_bounds_read_back() {
    let (mut gdi, dc) = context();
    let mut page = PageAttr::new();
    page.map_mode = MM_ANISOTROPIC;
    page.wnd_ext = Size { cx: 2, cy: 2 };
    page.vport_ext = Size { cx: 1, cy: 1 };
    gdi.load_page(dc, page).unwrap();
    gdi.compute_xform_coefficients(dc, DEVICE).unwrap();
    gdi.set_bounds_rect(dc, Some(Rect { left: 10, top: 10, right: 40, bottom: 60 }), 0x0002).unwrap();
    let (_, rect) = gdi.get_bounds_rect(dc, true, 0).unwrap();
    assert_eq!(rect, Some(Rect { left: 10, top: 10, right: 40, bottom: 60 }));
    let mut point = [Point { x: 40, y: 60 }];
    gdi.transform_points(dc, LP_TO_DP, &mut point).unwrap();
    assert_eq!(point[0], Point { x: 20, y: 30 });
    assert_eq!(gdi.page_attr(dc).unwrap(), page);
}
