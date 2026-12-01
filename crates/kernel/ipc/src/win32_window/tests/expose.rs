use super::*;
use crate::win32_window::{WindowPosition, WindowRect};

const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const NOREDRAW: u32 = 0x0008;
const TID: u64 = 7;

fn rect(left: i32, top: i32, right: i32, bottom: i32) -> WindowRect { WindowRect { left, top, right, bottom } }

fn shown(state: &mut WindowManager, parent: Option<WindowId>, r: WindowRect) -> WindowId {
    let id = state.create(TID, parent, 0x1000).unwrap();
    state.set_window_styles(id, WS_VISIBLE | if parent.is_some() { WS_CHILD } else { 0 }, 0).unwrap();
    state.set_visible(id, true).unwrap();
    state.set_rect(id, r).unwrap();
    state.set_client_rect(id, r).unwrap();
    id
}

/// Root 100x100 with one 20x20 child at (10,10); no damage pending.
fn scene() -> (WindowManager, WindowId, WindowId) {
    let mut state = WindowManager::new();
    let root = shown(&mut state, None, rect(0, 0, 100, 100));
    let child = shown(&mut state, Some(root), rect(10, 10, 30, 30));
    for id in [root, child] { let _ = state.begin_paint(id); let _ = state.end_paint(id); }
    assert!(state.update_region(root).unwrap().is_empty());
    (state, root, child)
}

fn moved(child: WindowId, r: WindowRect, flags: u32) -> WindowPosition {
    WindowPosition { window: child, rect: r, client: None, order: None, visible: None, flags, notify_geometry: false }
}

#[test]
fn hiding_a_child_invalidates_the_parent_area_it_covered() {
    let (mut state, root, child) = scene();
    state.show(TID, child, false).unwrap();
    assert_eq!(state.update_region(root).unwrap().bounds(), Some(rect(10, 10, 30, 30)));
}

#[test]
fn moving_a_child_invalidates_only_the_uncovered_parent_area() {
    let (mut state, root, child) = scene();
    state.apply_position(TID, moved(child, rect(20, 10, 40, 30), 0)).unwrap();
    assert_eq!(state.update_region(root).unwrap().bounds(), Some(rect(10, 10, 20, 30)));
    // The bits moved with the window: a move alone reveals nothing on it.
    assert!(state.update_region(child).unwrap().is_empty(), "{:?} {:?}", state.update_region(child).unwrap().bounds(), state.get(child).unwrap().client_rect);
}

#[test]
fn noredraw_move_exposes_nothing() {
    let (mut state, root, child) = scene();
    state.apply_position(TID, moved(child, rect(50, 50, 70, 70), NOREDRAW)).unwrap();
    assert!(state.update_region(root).unwrap().is_empty());
}

#[test]
fn destroying_a_visible_child_invalidates_the_parent_area_it_covered() {
    let (mut state, root, child) = scene();
    let grandchild = shown(&mut state, Some(child), rect(0, 0, 5, 5));
    state.destroy(child).unwrap();
    assert!(state.get(grandchild).is_none());
    assert_eq!(state.update_region(root).unwrap().bounds(), Some(rect(10, 10, 30, 30)));
}

#[test]
fn exposure_descends_into_siblings_under_the_revealed_area() {
    let (mut state, root, child) = scene();
    let under = shown(&mut state, Some(root), rect(0, 0, 50, 50));
    state.apply_position(TID, moved(under, rect(0, 0, 50, 50), NOREDRAW)).unwrap();
    // Put the moving child above `under` again, then clear all damage.
    state.apply_position(TID, WindowPosition { order: Some(PositionOrder::Top), ..moved(child, rect(10, 10, 30, 30), NOREDRAW) }).unwrap();
    for id in [root, child, under] { let _ = state.begin_paint(id); let _ = state.end_paint(id); }
    state.show(TID, child, false).unwrap();
    assert_eq!(state.update_region(under).unwrap().bounds(), Some(rect(10, 10, 30, 30)));
}

#[test]
fn top_level_hide_exposes_no_parent() {
    let (mut state, root, _) = scene();
    state.show(TID, root, false).unwrap();
    assert!(state.update_region(root).unwrap().is_empty());
}
