use super::*;
use crate::win32_gdi::{DcLeaseRequest,LeaseOwner,DCX_CACHE,TYPE_PEN};
use crate::win32_window::{PaintRegion,WindowRect};

#[test]
fn line_commits_position_only_on_success_and_rop_truth_tables_are_exact(){
    let mut g=GdiManager::new();let dc=g.create_dc(5,4).unwrap();
    let pen=g.create_pen(0,1,0x123456).unwrap();g.select_pen(dc,pen).unwrap();
    assert_eq!(g.selected_object(dc,TYPE_PEN),Some(pen));
    g.pen_line_to(dc,(4,0),None).unwrap();assert_eq!(&g.pixels(dc).unwrap()[..5],&[0x123456,0x123456,0x123456,0x123456,0]);
    assert_eq!(g.text_state(dc).unwrap().attributes.current_position,(4,0));
    let wide=g.create_pen(0,3,0).unwrap();g.select_pen(dc,wide).unwrap();
    // A wide pen strokes through its coverage region and commits the position.
    g.pen_line_to(dc,(0,3),None).unwrap();assert_eq!(g.text_state(dc).unwrap().attributes.current_position,(0,3));
    let p=0x123456;let d=0x654321;
    // The truth table covers every stored bit: R2_WHITE sets the whole word.
    let expected=[0,!(p|d),!p&d,!p,p&!d,!d,p^d,!(p&d),p&d,!(p^d),d,!p|d,p,p|!d,p|d,u32::MAX];
    for (index,value) in expected.into_iter().enumerate(){assert_eq!(rop2(index as u16+1,p,d),value);}
}
#[test]
fn rectangle_fills_interior_outlines_once_and_preserves_position(){
    let mut g=GdiManager::new();let dc=g.create_dc(6,6).unwrap();
    let pen=g.create_pen(0,1,0x123456).unwrap();g.select_pen(dc,pen).unwrap();
    g.set_text_position(dc,(5,5)).unwrap();let mut state=g.pen_raster_state(dc).unwrap();state.rop=7;
    g.pen_rectangle(dc,Rect{left:5,top:5,right:1,bottom:1},Some(state)).unwrap();
    for y in 0..6 {for x in 0..6 {let expected=if (1..5).contains(&x)&&(1..5).contains(&y){
        if x==1||x==4||y==1||y==4{0x123456}else{RGB}
    }else{0};assert_eq!(g.pixels(dc).unwrap()[y*6+x],expected,"{x},{y}");}}
    assert_eq!(g.text_state(dc).unwrap().attributes.current_position,(5,5));
}
#[test]
fn leased_lines_keep_negative_origin_exact_holes_and_inactive_rejection(){
    let mut g=GdiManager::new();let backing=g.acquire_window_dc(7,8,5).unwrap();
    let mut visible=PaintRegion::from_rect(WindowRect{left:-2,top:0,right:5,bottom:3}).unwrap();
    visible.subtract(&PaintRegion::from_rect(WindowRect{left:0,top:0,right:2,bottom:3}).unwrap()).unwrap();
    let dc=g.acquire_dc_lease(DcLeaseRequest{hwnd:7,backing_hwnd:7,backing,origin:(2,1),screen_origin:(0,0),
        width:5,height:3,visible,flags:DCX_CACHE,owner:LeaseOwner::Cached,clip_handle:0}).unwrap();
    let p=g.create_pen(0,1,0xabcdef).unwrap();g.select_pen(dc,p).unwrap();
    g.set_text_position(dc,(i32::MIN,1)).unwrap();g.pen_line_to(dc,(i32::MAX,1),None).unwrap();
    assert_eq!(&g.pixels(backing).unwrap()[16..24],&[0xabcdef,0xabcdef,0,0,0xabcdef,0xabcdef,0xabcdef,0]);
    g.release_dc_lease(dc).unwrap();assert!(g.select_pen(dc,p).is_err());assert_eq!(g.selected_object(dc,TYPE_PEN),None);
    assert!(g.pen_line_to(dc,(0,0),None).is_err());
}
#[test]
fn dashed_clipping_preserves_phase_and_transparent_gaps(){
    let mut g=GdiManager::new();let dc=g.create_dc(8,2).unwrap();
    let p=g.create_pen(2,1,0x112233).unwrap();g.select_pen(dc,p).unwrap();
    let mut state=g.pen_raster_state(dc).unwrap();state.position=(-4,0);state.opaque=false;
    g.pen_line_to(dc,(8,0),Some(state)).unwrap();
    assert_eq!(&g.pixels(dc).unwrap()[..8],&[0,0,0x112233,0x112233,0x112233,0,0,0]);
    assert_eq!(g.text_state(dc).unwrap().attributes.current_position,(0,0));
}
#[test]
fn compatible_null_pen_fill_and_degenerate_outline_use_integer_device_bounds(){
    let mut g=GdiManager::new();let dc=g.create_dc(5,5).unwrap();
    let null=g.create_pen(5,0,0).unwrap();g.select_pen(dc,null).unwrap();
    g.pen_rectangle(dc,Rect{left:0,top:0,right:4,bottom:4},None).unwrap();
    for y in 0..5{for x in 0..5{assert_eq!(g.pixels(dc).unwrap()[y*5+x],if x<4&&y<4{RGB}else{0});}}
    let small=g.create_dc(2,2).unwrap();
    let p=g.create_pen(0,1,RGB).unwrap();g.select_pen(small,p).unwrap();
    g.pen_rectangle(small,Rect{left:0,top:0,right:1,bottom:1},None).unwrap();
    assert!(g.pixels(small).unwrap().iter().all(|p|*p==0));
}

#[test]
fn translated_strokes_and_fill_share_device_bounds_without_moving_logical_position(){
    let mut g=GdiManager::new();let dc=g.create_dc(10,8).unwrap();
    let pen=g.create_pen(0,1,0x123456).unwrap();g.select_pen(dc,pen).unwrap();
    let mut state=g.pen_raster_state(dc).unwrap();state.origin=(3,2);state.position=(0,0);
    g.pen_rectangle(dc,Rect{left:0,top:0,right:4,bottom:4},Some(state)).unwrap();
    for y in 0..8 {for x in 0..10 {
        let inside=(3..7).contains(&x)&&(2..6).contains(&y);
        let edge=x==3||x==6||y==2||y==5;
        assert_eq!(g.pixels(dc).unwrap()[y*10+x],if inside{if edge{0x123456}else{RGB}}else{0});
    }}
    assert_eq!(g.text_state(dc).unwrap().attributes.current_position,(0,0));
    let before=g.pixels(dc).unwrap().to_vec();state.origin=(i64::MAX,0);
    assert!(g.pen_line_to(dc,(2,1),Some(state)).is_err());
    assert!(g.pen_rectangle(dc,Rect{left:0,top:0,right:4,bottom:4},Some(state)).is_err());
    assert_eq!(g.pixels(dc).unwrap(),before);
}

#[test]
fn viewport_translation_precedes_lease_origin_and_visible_holes(){
    let mut g=GdiManager::new();let backing=g.acquire_window_dc(7,10,6).unwrap();
    let mut visible=PaintRegion::from_rect(WindowRect{left:0,top:0,right:7,bottom:4}).unwrap();
    visible.subtract(&PaintRegion::from_rect(WindowRect{left:3,top:0,right:4,bottom:4}).unwrap()).unwrap();
    let dc=g.acquire_dc_lease(DcLeaseRequest{hwnd:7,backing_hwnd:7,backing,origin:(2,1),screen_origin:(0,0),
        width:7,height:4,visible,flags:DCX_CACHE,owner:LeaseOwner::Cached,clip_handle:0}).unwrap();
    let pen=g.create_pen(0,1,0xabcdef).unwrap();g.select_pen(dc,pen).unwrap();
    let mut state=g.pen_raster_state(dc).unwrap();state.origin=(2,1);state.position=(-1,1);
    g.pen_line_to(dc,(4,1),Some(state)).unwrap();
    for y in 0..6 {for x in 0..10 {
        assert_eq!(g.pixels(backing).unwrap()[y*10+x],if y==3&&(3..8).contains(&x)&&x!=5{0xabcdef}else{0});
    }}
}

#[test]
fn translated_point_runs_validate_all_coordinates_before_painting(){
    let mut g=GdiManager::new();let dc=g.create_dc(8,8).unwrap();
    let pen=g.create_pen(0,1,0x123456).unwrap();g.select_pen(dc,pen).unwrap();
    let mut state=g.pen_raster_state(dc).unwrap();state.origin=(2,1);
    assert!(g.pen_polyline(dc,&[(0,0),(2,0),(i32::MAX,1)],false,Some(state)).is_err());
    assert!(g.pixels(dc).unwrap().iter().all(|p|*p==0));
    g.pen_polyline(dc,&[(0,0),(2,0),(2,2)],false,Some(state)).unwrap();
    for(x,y)in[(2,1),(3,1),(4,1),(4,2)] {assert_eq!(g.pixels(dc).unwrap()[y*8+x],0x123456);}
    use crate::win32_gdi::{Point,ALTERNATE};
    g.brush_polygon(dc,&[Point{x:0,y:0},Point{x:3,y:0},Point{x:3,y:3},Point{x:0,y:3}],ALTERNATE,Some(state)).unwrap();
    assert_eq!(g.pixels(dc).unwrap()[2*8+3],RGB);
    assert_eq!(g.pixels(dc).unwrap()[0],0);
}

/// A three-pixel round-capped plain pen strokes a horizontal run three rows
/// thick, its round caps reaching past both ends, and fills a rectangle's
/// interior inside the wide outline.
#[test]
fn wide_plain_pen_strokes_three_rows_and_frames_rectangles(){
    let mut g=GdiManager::new();let dc=g.create_dc(16,9).unwrap();
    let pen=g.create_pen(0,3,0x123456).unwrap();g.select_pen(dc,pen).unwrap();
    g.set_text_position(dc,(3,4)).unwrap();g.pen_line_to(dc,(10,4),None).unwrap();
    let px=|g:&GdiManager,x:usize,y:usize|g.pixels(dc).unwrap()[y*16+x];
    for x in 3..10 {for y in 3..6 {assert_eq!(px(&g,x,y),0x123456,"body ({x},{y})");}}
    assert_eq!(px(&g,5,2),0);assert_eq!(px(&g,5,6),0);
    assert_eq!(px(&g,2,4),0x123456,"round cap before the start");assert_eq!(px(&g,11,4),0x123456,"round cap past the end");
    assert_eq!(px(&g,14,4),0);
    let frame=g.create_dc(16,10).unwrap();let pen=g.create_pen(0,3,0x123456).unwrap();g.select_pen(frame,pen).unwrap();
    g.pen_rectangle(frame,Rect{left:2,top:2,right:12,bottom:8},None).unwrap();
    let at=|g:&GdiManager,x:usize,y:usize|g.pixels(frame).unwrap()[y*16+x];
    assert_eq!(at(&g,2,4),0x123456,"left edge");assert_eq!(at(&g,7,2),0x123456,"top edge");
    assert_eq!(at(&g,7,5),RGB,"interior keeps the white stock brush");assert_eq!(at(&g,14,5),0);
}

#[test]
fn mapped_line_draws_device_pixels_but_commits_a_logical_endpoint() {
    let mut g = GdiManager::new();
    let dc = g.create_dc(10, 4).unwrap();
    let pen = g.create_pen(0, 0, 0x123456).unwrap();
    g.select_pen(dc, pen).unwrap();
    let mut page = g.page_attr(dc).unwrap();
    page.vport_ext = crate::win32_gdi::Size { cx: 2, cy: 2 };
    g.load_page(dc, page).unwrap();
    g.set_text_position(dc, (1, 1)).unwrap();
    g.logical_line_to(dc, (4, 1), None).unwrap();
    assert_eq!(g.text_state(dc).unwrap().attributes.current_position, (4, 1));
    for (index, pixel) in g.pixels(dc).unwrap().iter().enumerate() {
        assert_eq!(*pixel, if (22..28).contains(&index) { 0x123456 } else { 0 });
    }
}
