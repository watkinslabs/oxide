use super::*;
use crate::win32_window::styles::{WS_CHILD, WS_DISABLED, WS_MAXIMIZE, WS_MINIMIZE, WS_POPUP, WS_VISIBLE};

const TID: u64 = 7;
const WORK: WindowRect = WindowRect { left: 0, top: 24, right: 1024, bottom: 768 };

fn rect(l: i32, t: i32, r: i32, b: i32) -> WindowRect { WindowRect { left: l, top: t, right: r, bottom: b } }

fn top(w: &mut WindowManager, style: u32, at: WindowRect) -> WindowId {
    let id = w.create(TID, None, 0x1000).unwrap();
    w.set_window_styles(id, style, 0).unwrap();
    w.set_rect(id, at).unwrap();
    id
}

#[test]
fn refresh_records_the_rectangle_as_the_state_the_style_names() {
    let mut w = WindowManager::new();
    let id = top(&mut w, 0, rect(10, 20, 110, 220));
    let p = w.refresh_placement(id, WORK).unwrap();
    assert_eq!((p.normal, p.min_pos, p.max_pos, p.restore_max), (rect(10, 20, 110, 220), NO_POINT, NO_POINT, false));
    w.set_style_bits(id, WS_MINIMIZE, 0).unwrap();
    w.set_rect(id, rect(-32000, -32000, -31840, -31976)).unwrap();
    let p = w.refresh_placement(id, WORK).unwrap();
    assert_eq!((p.normal, p.min_pos), (rect(10, 20, 110, 220), (-32000, -32000)), "a minimized window keeps its normal rectangle");
}

#[test]
fn a_maximized_point_is_forgotten_unless_the_window_is_maximized_short_of_the_work_area() {
    let mut w = WindowManager::new();
    let id = top(&mut w, WS_MAXIMIZE, rect(-4, 20, 1028, 772));
    assert_eq!(w.refresh_placement(id, WORK).unwrap().max_pos, NO_POINT, "covers the work area");
    w.set_rect(id, rect(50, 60, 500, 400)).unwrap();
    assert_eq!(w.refresh_placement(id, WORK).unwrap().max_pos, (50, 60));
    w.set_style_bits(id, 0, WS_MAXIMIZE).unwrap();
    assert_eq!(w.refresh_placement(id, WORK).unwrap().max_pos, NO_POINT, "not maximized");
    let child = w.create(TID, Some(id), 0x1000).unwrap();
    w.set_window_styles(child, WS_CHILD, 0).unwrap();
    w.set_placement(child, WindowPlacement { max_pos: (3, 4), ..WindowPlacement::new() }).unwrap();
    w.forget_max_pos(child, WORK).unwrap();
    assert_eq!(w.placement(child).unwrap().max_pos, (3, 4), "a child keeps its point");
}

#[test]
fn restore_max_and_the_owned_popup_mark_are_recorded() {
    let mut w = WindowManager::new();
    let id = top(&mut w, 0, rect(0, 0, 10, 10));
    w.set_restore_max(id, true).unwrap();
    assert!(w.placement(id).unwrap().restore_max);
    w.set_needs_show_owned_popup(id, true).unwrap();
    assert!(w.get(id).unwrap().needs_show_owned_popup);
}

#[test]
fn activation_passes_to_the_owner_then_the_next_window_down_then_from_the_top() {
    let mut w = WindowManager::new();
    let shown = WS_VISIBLE;
    let owner = top(&mut w, shown, rect(0, 0, 10, 10));
    let bottom = top(&mut w, shown, rect(0, 0, 10, 10));
    let popup = top(&mut w, shown | WS_POPUP, rect(0, 0, 10, 10));
    w.set_popup_owner(popup, Some(owner)).unwrap();
    assert_eq!(w.activation_successor(popup), Some(owner), "the owner, though another window is between");
    w.set_style_bits(owner, WS_DISABLED, 0).unwrap();
    assert_eq!(w.activation_successor(popup), Some(bottom), "the next activatable window below");
    w.set_style_bits(bottom, WS_MINIMIZE, 0).unwrap();
    assert_eq!(w.activation_successor(popup), None);
    w.set_style_bits(owner, 0, WS_DISABLED).unwrap();
    assert_eq!(w.activation_successor(owner), Some(popup), "nothing below: from the top down to the window itself");
    assert!(!w.can_activate(bottom));
}
