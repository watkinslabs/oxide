//! Blits between device contexts, through the owner.
use super::*;

const PATCOPY: u32 = 0x00f0_0021;
const SRCINVERT: u32 = 0x0066_0046;

fn colors() -> SharedDcColors { SharedDcColors { brush: 0, text: 0, background: 0x00ff_ffff, background_mode: 2, brush_origin: (0, 0) } }

fn seeded(gdi: &mut GdiManager, width: i32, height: i32, pixels: &[u32]) -> u32 {
    let dc = gdi.create_dc(width, height).unwrap();
    gdi.blit_pixels(dc, 0, 0, width, height, width, pixels).unwrap();
    dc
}

#[test]
fn a_copy_moves_source_pixels_and_a_pattern_only_code_never_reads_the_source() {
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 2, 2, &[1, 2, 3, 4]);
    let dst = gdi.create_dc(2, 2).unwrap();
    gdi.bit_blt(dst, 0, 0, 2, 2, src, 0, 0, SRCCOPY, colors(), 0x00ff_ffff).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[1, 2, 3, 4]);
    // A pattern-only code paints the selected brush and ignores the source.
    let brush = gdi.create_solid_brush(0x0000_00ff).unwrap();
    gdi.select_brush(dst, brush).unwrap();
    gdi.bit_blt(dst, 0, 0, 2, 2, src, 0, 0, PATCOPY, colors(), 0x00ff_ffff).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0xff; 4]);
}

#[test]
fn a_three_operand_code_combines_pattern_source_and_destination() {
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 1, 1, &[0x00ff_0000]);
    let dst = seeded(&mut gdi, 1, 1, &[0x0000_ff00]);
    gdi.bit_blt(dst, 0, 0, 1, 1, src, 0, 0, SRCINVERT, colors(), 0x00ff_ffff).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0x00ff_ff00]);
}

#[test]
fn a_blit_onto_the_same_context_reads_its_pre_operation_pixels() {
    let mut gdi = GdiManager::new();
    let dc = seeded(&mut gdi, 4, 1, &[1, 2, 3, 4]);
    gdi.bit_blt(dc, 1, 0, 3, 1, dc, 0, 0, SRCCOPY, colors(), 0x00ff_ffff).unwrap();
    assert_eq!(gdi.pixels(dc).unwrap(), &[1, 1, 2, 3]);
}

#[test]
fn a_stretched_copy_scales_the_source_across_the_destination() {
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 2, 1, &[0x0000_00ff, 0x00ff_0000]);
    let dst = gdi.create_dc(4, 1).unwrap();
    gdi.stretch_blt(dst, BltCoords { x: 0, y: 0, width: 4, height: 1 }, src,
        BltCoords { x: 0, y: 0, width: 2, height: 1 }, SRCCOPY, colors(), 0x00ff_ffff, COLORONCOLOR).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0xff, 0xff, 0x00ff_0000, 0x00ff_0000]);
    // A positive two-pixel source shrunk to one device pixel loses its last column.
    let small = gdi.create_dc(1, 1).unwrap();
    gdi.stretch_blt(small, BltCoords { x: 0, y: 0, width: 1, height: 1 }, src,
        BltCoords { x: 0, y: 0, width: 2, height: 1 }, SRCCOPY, colors(), 0x00ff_ffff, WHITEONBLACK).unwrap();
    assert_eq!(gdi.pixels(small).unwrap(), &[0xff]);
    // Reversing the source keeps both columns in the union.
    gdi.stretch_blt(small, BltCoords { x: 0, y: 0, width: 1, height: 1 }, src,
        BltCoords { x: 1, y: 0, width: -2, height: 1 }, SRCCOPY, colors(), 0x00ff_ffff, WHITEONBLACK).unwrap();
    assert_eq!(gdi.pixels(small).unwrap(), &[0x00ff_00ff]);
}

#[test]
fn an_empty_extent_is_refused_and_writes_nothing() {
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 2, 2, &[1, 2, 3, 4]);
    let dst = gdi.create_dc(2, 2).unwrap();
    assert_eq!(gdi.stretch_blt(dst, BltCoords { x: 0, y: 0, width: 0, height: 2 }, src,
        BltCoords { x: 0, y: 0, width: 2, height: 2 }, SRCCOPY, colors(), 0x00ff_ffff, COLORONCOLOR), Err(GdiError::InvalidDimensions));
    assert_eq!(gdi.bit_blt(dst, 0, 0, 2, 2, 99, 0, 0, SRCCOPY, colors(), 0x00ff_ffff), Err(GdiError::NoSuchObject));
    assert_eq!(gdi.pixels(dst).unwrap(), &[0; 4]);
}

#[test]
fn the_transparent_colour_leaves_the_destination_and_a_mirror_is_refused() {
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 2, 1, &[0x0000_00ff, 0x00ff_0000]);
    let dst = seeded(&mut gdi, 2, 1, &[0x0011_1111, 0x0022_2222]);
    let (whole, source) = (BltCoords { x: 0, y: 0, width: 2, height: 1 }, BltCoords { x: 0, y: 0, width: 2, height: 1 });
    gdi.transparent_blt(dst, whole, src, source, 0x0000_00ff).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0x0011_1111, 0x00ff_0000]);
    let mirrored = BltCoords { x: 0, y: 0, width: -2, height: 1 };
    assert_eq!(gdi.transparent_blt(dst, mirrored, src, source, 0), Err(GdiError::InvalidDimensions));
}

#[test]
fn alpha_refuses_negative_extents_an_oversized_source_and_an_overlapping_self_blit() {
    let mut gdi = GdiManager::new();
    let dc = seeded(&mut gdi, 4, 1, &[1, 2, 3, 4]);
    let blend = BlendFunction { op: AC_SRC_OVER, flags: 0, source_constant_alpha: 255, alpha_format: 0 };
    let whole = BltCoords { x: 0, y: 0, width: 2, height: 1 };
    assert_eq!(gdi.alpha_blend(dc, BltCoords { x: 0, y: 0, width: -1, height: 1 }, dc, whole, blend), Err(GdiError::InvalidDimensions));
    assert_eq!(gdi.alpha_blend(dc, whole, dc, BltCoords { x: 3, y: 0, width: 4, height: 1 }, blend), Err(GdiError::InvalidDimensions));
    assert_eq!(gdi.alpha_blend(dc, whole, dc, whole, blend), Err(GdiError::InvalidDimensions));
    assert_eq!(gdi.pixels(dc).unwrap(), &[1, 2, 3, 4]);
}

#[test]
fn a_half_transparent_source_mixes_into_the_destination() {
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 1, 1, &[0x00ff_ffff]);
    let dst = seeded(&mut gdi, 1, 1, &[0x0000_0000]);
    let blend = BlendFunction { op: AC_SRC_OVER, flags: 0, source_constant_alpha: 128, alpha_format: 0 };
    let whole = BltCoords { x: 0, y: 0, width: 1, height: 1 };
    gdi.alpha_blend(dst, whole, src, whole, blend).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0x0080_8080]);
}

#[test]
fn a_gradient_paints_its_shape_and_refuses_an_unnamed_vertex() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(4, 1).unwrap();
    let vertices = [TriVertex { x: 0, y: 0, red: 0, green: 0, blue: 0, alpha: 0 },
        TriVertex { x: 4, y: 1, red: 0xff00, green: 0, blue: 0, alpha: 0 }];
    gdi.gradient_fill(dc, &vertices, &[0, 1], GRADIENT_FILL_RECT_H).unwrap();
    assert_eq!(gdi.pixels(dc).unwrap(), &[0, 0x003f_0000, 0x007f_0000, 0x00bf_0000]);
    assert_eq!(gdi.gradient_fill(dc, &vertices, &[0, 5], GRADIENT_FILL_RECT_H), Err(GdiError::InvalidDimensions));
}

#[test]
fn blits_reach_the_bitmap_a_memory_context_selected() {
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 2, 1, &[0x00ff_0000, 0x0000_00ff]);
    let dst = gdi.create_dc(1, 1).unwrap();
    let bitmap = gdi.create_bitmap(2, 1, 1, 32, None).unwrap();
    gdi.select_bitmap(dst, bitmap).unwrap();
    gdi.bit_blt(dst, 0, 0, 2, 1, src, 0, 0, SRCCOPY, colors(), 0x00ff_ffff).unwrap();
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(0, 0), Some(0x00ff_0000));
    assert_eq!(gdi.bitmap(bitmap).unwrap().pixel(1, 0), Some(0x0000_00ff));
    // The bitmap is now the only pixel store the context has.
    assert!(gdi.pixels(dst).is_none());
    let back = gdi.create_dc(2, 1).unwrap();
    gdi.bit_blt(back, 0, 0, 2, 1, dst, 0, 0, SRCCOPY, colors(), 0x00ff_ffff).unwrap();
    assert_eq!(gdi.pixels(back).unwrap(), &[0x00ff_0000, 0x0000_00ff]);
}

/// A parent drawing into its child's context through a moved origin names its
/// own client coordinates; the translation moves them onto the child's device
/// pixels, so a band image drawn at the parent's (1,1) lands at the child's
/// origin. Extents never change, and a translation out of range refuses.
#[test]
fn a_translated_blit_lands_at_the_device_position_its_origin_names() {
    let logical = BltCoords { x: 1, y: 1, width: 3, height: 1 };
    let device = logical.translated((-1, -1)).unwrap();
    assert_eq!(device, BltCoords { x: 0, y: 0, width: 3, height: 1 });
    assert_eq!(BltCoords { x: i32::MAX, y: 0, width: 1, height: 1 }.translated((1, 0)), None);
    assert_eq!(translate_point(5, -3, (-7, 31)), Some((-2, 28)));
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 3, 1, &[7, 8, 9]);
    let dst = gdi.create_dc(4, 2).unwrap();
    gdi.stretch_blt(dst, device, src, BltCoords { x: 0, y: 0, width: 3, height: 1 }, SRCCOPY, colors(),
        0x00ff_ffff, COLORONCOLOR).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[7, 8, 9, 0, 0, 0, 0, 0]);
}

#[test]
fn raster_corners_map_the_picture_page_and_preserve_shared_edges() {
    use crate::win32_gdi::{DcAttr, PageAttr, Size};
    let mut page = PageAttr::new();
    page.wnd_ext = Size { cx: 212, cy: 212 };
    page.vport_ext = Size { cx: 8, cy: -8 };
    page.vport_org.y = 8;
    let map = RasterMap::new(DcAttr::new(), Some(page)).unwrap();
    let picture = BltCoords { x: 0, y: 212, width: 212, height: -212 };
    assert_eq!(map.rect(picture, SRCCOPY), Some(BltCoords { x: 0, y: 0, width: 8, height: 8 }));
    let left = map.rect(BltCoords { width: 40, ..picture }, SRCCOPY).unwrap();
    let right = map.rect(BltCoords { x: 40, width: 40, ..picture }, SRCCOPY).unwrap();
    assert_eq!((left.width, right.x, right.width), (2, 2, 1));
    assert_eq!(map.rect(BltCoords { x: i32::MAX, ..picture }, SRCCOPY), None);
    page.wnd_ext.cx = 0;
    assert!(RasterMap::new(DcAttr::new(), Some(page)).is_none());
}

#[test]
fn raster_maps_world_before_page_and_preserves_bitmap_orientation_on_request() {
    use crate::win32_gdi::{DcAttr, LAYOUT_RTL};
    let mut attr = DcAttr::new();
    attr.world_to_wnd.dx = 3.0;
    attr.page.vport_ext.cx = 2;
    assert_eq!(RasterMap::new(attr, None).unwrap().point(1, 1), Some((8, 1)));
    attr = DcAttr::new();
    attr.vis_rect.right = 10;
    attr.page.layout = LAYOUT_RTL;
    let map = RasterMap::new(attr, None).unwrap();
    let area = BltCoords { x: 1, y: 2, width: 3, height: 2 };
    assert_eq!(map.rect(area, SRCCOPY), Some(BltCoords { x: 8, width: -3, ..area }));
    assert_eq!(map.rect(area, SRCCOPY | NOMIRRORBITMAP), Some(BltCoords { x: 5, ..area }));
}

#[test]
fn mirrored_blits_include_the_origin_pixel_at_either_end() {
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 3, 1, &[1, 2, 3]);
    let dst = gdi.create_dc(3, 1).unwrap();
    let forward = BltCoords { x: 0, y: 0, width: 3, height: 1 };
    let reverse = BltCoords { x: 2, width: -3, ..forward };
    for (to, from) in [(reverse, forward), (forward, reverse)] {
        gdi.stretch_blt(dst, to, src, from, SRCCOPY, colors(), 0, COLORONCOLOR).unwrap();
        assert_eq!(gdi.pixels(dst).unwrap(), &[3, 2, 1]);
    }
}

#[test]
fn gradient_retains_fractional_channel_bits_and_orders_reversed_vertices() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(2, 1).unwrap();
    let vertices = [
        TriVertex { x: 0, y: 0, red: 0x00ff, green: 0xffff, blue: 0, alpha: 0x2000 },
        TriVertex { x: 2, y: 1, red: 0x01ff, green: 0, blue: 0xff00, alpha: 0x8000 },
    ];
    for indices in [[0, 1], [1, 0]] {
        gdi.gradient_fill(dc, &vertices, &indices, GRADIENT_FILL_RECT_H).unwrap();
        assert_eq!(gdi.pixels(dc).unwrap(), &[0x2000ff00, 0x50017f7f]);
    }
}

#[test]
fn gradient_triangle_shared_diagonal_has_one_owner_in_either_order() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(3, 3).unwrap();
    let point = |x, y, red| TriVertex { x, y, red, green: 0, blue: 0, alpha: 0 };
    let v = [point(0,0,256), point(3,0,256), point(0,3,256),
        point(3,0,512), point(0,3,512), point(3,3,512)];
    for indices in [[0,1,2,3,4,5], [5,4,3,2,1,0]] {
        gdi.gradient_fill(dc, &v, &indices, GRADIENT_FILL_TRIANGLE).unwrap();
        assert_eq!(gdi.pixels(dc).unwrap(), &[65536,65536,65536, 65536,65536,131072, 65536,131072,131072]);
    }
}

#[test]
fn gradient_clips_extreme_coordinates_without_changing_the_interpolation_origin() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(1, 1).unwrap();
    let v = [TriVertex { x: i32::MIN, y: 0, red: 0, green: 0, blue: 0, alpha: 0 },
        TriVertex { x: i32::MAX, y: 1, red: 0xff00, green: 0, blue: 0, alpha: 0 }];
    gdi.gradient_fill(dc, &v, &[0, 1], GRADIENT_FILL_RECT_H).unwrap();
    assert_eq!(gdi.pixels(dc).unwrap(), &[0x007f0000]);
}

#[test]
fn clipped_triangle_steps_equal_exact_area_weights_for_every_vertex_order() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(19, 17).unwrap();
    let v = [
        TriVertex { x: -3, y: -5, red: 65535, green: 37, blue: 751, alpha: 0x5566 },
        TriVertex { x: 24, y: -5, red: 3, green: 0xabe2, blue: 159, alpha: 0xfffe },
        TriVertex { x: -3, y: 20, red: 879, green: 0x99ab, blue: 65500, alpha: 13 },
    ];
    for order in [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]] {
        gdi.fill_rect(dc, Rect { left: 0, top: 0, right: 19, bottom: 17 }, 0).unwrap();
        gdi.gradient_fill(dc, &v, &order, GRADIENT_FILL_TRIANGLE).unwrap();
        for y in 0..17 {
            for x in 0..19 {
                let b = (x + 3) * 25;
                let c = (y + 5) * 27;
                let a = 27 * 25 - b - c;
                let component = |get: fn(TriVertex) -> u16| {
                    ((a * i32::from(get(v[0])) + b * i32::from(get(v[1])) + c * i32::from(get(v[2]))) / (27 * 25 * 256)) as u32
                };
                let expected = if a <= 0 { 0 } else { component(|p| p.alpha) << 24 | component(|p| p.red) << 16
                    | component(|p| p.green) << 8 | component(|p| p.blue) };
                assert_eq!(gdi.pixels(dc).unwrap()[(19 * y + x) as usize], expected, "{order:?} at {x},{y}");
            }
        }
    }
}

#[test]
fn clipped_mirrors_preserve_the_side_of_destination_coverage() {
    let mut gdi = GdiManager::new();
    let dst = gdi.create_dc(8,1).unwrap();
    let src = seeded(&mut gdi,3,1,&[1,2,3]);
    gdi.stretch_blt(dst, BltCoords { x:0, y:0, width:8, height:1 }, src,
        BltCoords { x:2, y:0, width:-8, height:1 }, SRCCOPY, colors(), 0, COLORONCOLOR).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[0,0,0,0,0,3,2,1]);
    let small = gdi.create_dc(2,2).unwrap();
    gdi.blt_raster(small, BltCoords { x:1, y:1, width:-2, height:-2 },
        BltCoords { x:1, y:-1, width:2, height:2 }, &[1,2,3,4], 2,2,SRCCOPY,colors(),COLORONCOLOR).unwrap();
    assert_eq!(gdi.pixels(small).unwrap(), &[0,0,2,0]);
}

#[test]
fn a_reversed_device_axis_blends_after_mapping_positive_extents() {
    let mut gdi = GdiManager::new();
    let src = seeded(&mut gdi, 2, 1, &[1, 2]);
    let dst = gdi.create_dc(2,1).unwrap();
    let blend = BlendFunction { op: AC_SRC_OVER, flags: 0, source_constant_alpha: 255, alpha_format: 0 };
    let whole = BltCoords { x: 0, y: 0, width: 2, height: 1 };
    let reversed = BltCoords { x: 1, width: -2, ..whole };
    assert_eq!(gdi.alpha_blend(dst,reversed,src,whole,blend),Err(GdiError::InvalidDimensions));
    gdi.alpha_blend_device(dst,reversed,src,whole,blend).unwrap();
    assert_eq!(gdi.pixels(dst).unwrap(), &[2,1]);
}

#[test]
fn only_visible_degenerate_triangles_fail_and_the_batch_continues() {
    let mut gdi = GdiManager::new();
    let dc = gdi.create_dc(4,4).unwrap();
    let vertex = |x,y| TriVertex { x,y,red:0xff00,green:0,blue:0,alpha:0 };
    let vertices = [vertex(0,0), vertex(4,4), vertex(0,4), vertex(8,8)];
    gdi.gradient_fill(dc,&vertices,&[0,0,0,1,3,3],GRADIENT_FILL_TRIANGLE).unwrap();
    assert_eq!(gdi.gradient_fill(dc,&vertices,&[0,1,1,0,1,2],GRADIENT_FILL_TRIANGLE),Err(GdiError::InvalidDimensions));
    assert_eq!(gdi.pixels(dc).unwrap()[8],0xff0000);
}
