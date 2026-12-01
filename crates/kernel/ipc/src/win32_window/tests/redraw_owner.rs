//! One update-region owner across visibility changes: dialog over dialog
//! inside one parent, hide/destroy, clip-children, z-order, BeginPaint and
//! owned popups. Expected regions follow the reference server's
//! set_window_pos/expose/redraw rules.
use super::super::*;
use crate::win32_window::{WindowPosition, WindowRect, PositionOrder, MessageFilter, WM_PAINT};

const TID: u64 = 7;
const WS_CHILD: u32 = 0x4000_0000;
const WS_POPUP: u32 = 0x8000_0000;
const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const SWP_NOREDRAW: u32 = 0x0008;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_FRAMECHANGED: u32 = 0x0020;
const SWP_HIDEWINDOW: u32 = 0x0080;
const SWP_NOCOPYBITS: u32 = 0x0100;
const QS_PAINT: u32 = 0x0020;
const ALL: MessageFilter = MessageFilter { hwnd: None, first: 0, last: u32::MAX };

fn rect(left: i32, top: i32, right: i32, bottom: i32) -> WindowRect { WindowRect { left, top, right, bottom } }

fn shown(state: &mut WindowManager, parent: Option<WindowId>, style: u32, r: WindowRect) -> WindowId {
    let id = state.create(TID, parent, 0x1000).unwrap();
    state.set_window_styles(id, WS_VISIBLE | style, 0).unwrap();
    state.set_visible(id, true).unwrap();
    state.set_rect(id, r).unwrap();
    state.set_client_rect(id, r).unwrap();
    id
}

fn clean(state: &mut WindowManager) {
    for id in state.window_handles() { if state.begin_paint(id).is_ok() { state.end_paint(id).unwrap(); } }
    assert_eq!(state.pending_status(TID) & QS_PAINT, 0);
}

fn area(region: &PaintRegion) -> i64 {
    region.rects().iter().map(|r| i64::from(r.right - r.left) * i64::from(r.bottom - r.top)).sum()
}

/// Exact coverage: same area and every expected rectangle inside.
fn assert_region(region: PaintRegion, expected: &[WindowRect]) {
    let want = PaintRegion::from_rects(expected).unwrap();
    let mut missing = want.try_copy().unwrap(); missing.subtract(&region).unwrap();
    assert!(missing.is_empty() && area(&region) == area(&want), "region {:?} expected {:?}", region.rects(), expected);
}

fn position(id: WindowId, r: WindowRect, flags: u32) -> WindowPosition {
    WindowPosition { window: id, rect: r, client: None, order: None, visible: None, flags: SWP_NOACTIVATE | flags }
}

/// Parent 200x200; dialog A (10,10)-(110,110); dialog B (50,50)-(150,150) above A.
fn dialogs() -> (WindowManager, WindowId, WindowId, WindowId) {
    let mut state = WindowManager::new();
    let parent = shown(&mut state, None, WS_POPUP, rect(0, 0, 200, 200));
    let a = shown(&mut state, Some(parent), WS_CHILD | WS_CLIPSIBLINGS, rect(10, 10, 110, 110));
    let b = shown(&mut state, Some(parent), WS_CHILD | WS_CLIPSIBLINGS, rect(50, 50, 150, 150));
    clean(&mut state);
    (state, parent, a, b)
}

/// The paint the thread takes next, opened and closed, with its erase and
/// nonclient obligations.
fn paint_next(state: &mut WindowManager) -> Option<(WindowId, bool, bool)> {
    let message = state.take_pending_paint(TID, ALL, true)?;
    assert_eq!(message.message, WM_PAINT);
    let id = message.hwnd.unwrap();
    state.begin_paint(id).unwrap();
    let session = state.paint_session(id).unwrap();
    state.end_paint(id).unwrap();
    Some((id, session.erase, session.nonclient))
}

#[test]
fn moving_dialog_b_away_repaints_exactly_what_it_uncovered_on_a_and_the_parent() {
    let (mut state, parent, a, b) = dialogs();
    state.apply_position(TID, position(b, rect(120, 120, 190, 190), 0)).unwrap();
    assert_region(state.update_region(parent).unwrap(), &[rect(50, 50, 150, 120), rect(50, 120, 120, 150)]);
    assert_region(state.update_region(a).unwrap(), &[rect(40, 40, 100, 100)]);
    assert!(state.update_region(b).unwrap().is_empty(), "a move with preserved bits reveals nothing on the window");
    // Parent before child; the parent erases without frame, the child also redraws its frame.
    assert_eq!(paint_next(&mut state), Some((parent, true, false)));
    assert_eq!(paint_next(&mut state), Some((a, true, true)));
    assert_eq!(paint_next(&mut state), None);
}

#[test]
fn hiding_or_destroying_dialog_b_repaints_a_and_the_parent_and_drops_b() {
    for destroy in [false, true] {
        let (mut state, parent, a, b) = dialogs();
        state.invalidate(b, None).unwrap();
        if destroy { state.destroy(b).unwrap(); }
        else { state.apply_position(TID, WindowPosition { visible: Some(false), ..position(b, rect(50, 50, 150, 150), SWP_HIDEWINDOW) }).unwrap(); }
        assert_region(state.update_region(parent).unwrap(), &[rect(50, 50, 150, 150)]);
        assert_region(state.update_region(a).unwrap(), &[rect(40, 40, 100, 100)]);
        assert!(!state.dirty_windows().contains(&b), "hidden or destroyed B keeps paint state (destroy={destroy})");
        assert_eq!(paint_next(&mut state).map(|p| p.0), Some(parent));
        assert_eq!(paint_next(&mut state).map(|p| p.0), Some(a));
        assert_eq!(paint_next(&mut state), None);
        assert_eq!(state.pending_status(TID) & QS_PAINT, 0, "destroy={destroy}");
    }
}

#[test]
fn a_hidden_window_and_its_children_are_validated_even_without_redraw() {
    let (mut state, _, a, b) = dialogs();
    let control = shown(&mut state, Some(b), WS_CHILD, rect(5, 5, 20, 20));
    state.invalidate(b, None).unwrap();
    assert!(state.dirty_windows().contains(&control));
    state.apply_position(TID, WindowPosition { visible: Some(false), ..position(b, rect(50, 50, 150, 150), SWP_HIDEWINDOW | SWP_NOREDRAW) }).unwrap();
    assert!(state.dirty_windows().is_empty(), "left dirty: {:?}", state.dirty_windows());
    assert!(state.update_region(a).unwrap().is_empty(), "NOREDRAW exposes nothing");
    assert_eq!(state.pending_status(TID) & QS_PAINT, 0, "a hidden window holds QS_PAINT with no WM_PAINT to give");
}

#[test]
fn clip_children_keeps_invalidation_off_children_unless_all_children() {
    let (mut state, parent, a, b) = dialogs();
    state.invalidate_rect(parent, None, true).unwrap();
    assert_region(state.update_region(a).unwrap(), &[rect(0, 0, 100, 100)]);
    assert_region(state.update_region(b).unwrap(), &[rect(0, 0, 100, 100)]);
    clean(&mut state);
    let style = state.get(parent).unwrap().style;
    state.set_window_styles(parent, style | WS_CLIPCHILDREN, 0).unwrap();
    state.invalidate_rect(parent, None, true).unwrap();
    assert!(state.update_region(a).unwrap().is_empty() && state.update_region(b).unwrap().is_empty());
    clean(&mut state);
    state.redraw_tree(parent, None, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN, |_, _, r| r.try_copy()).unwrap();
    assert!(!state.update_region(a).unwrap().is_empty() && !state.update_region(b).unwrap().is_empty());
}

#[test]
fn raising_the_lower_dialog_exposes_the_area_it_was_hidden_under() {
    let (mut state, parent, a, b) = dialogs();
    state.apply_position(TID, WindowPosition { order: Some(PositionOrder::Top), ..position(a, rect(10, 10, 110, 110), 0) }).unwrap();
    assert_region(state.update_region(a).unwrap(), &[rect(40, 40, 100, 100)]);
    assert!(state.update_region(b).unwrap().is_empty());
    assert!(state.update_region(parent).unwrap().is_empty());
}

#[test]
fn begin_paint_validates_end_paint_ends_and_update_region_reports() {
    let (mut state, parent, a, _) = dialogs();
    state.redraw_tree(parent, Some(&PaintRegion::from_rect(rect(0, 0, 60, 60)).unwrap()), RDW_INVALIDATE | RDW_NOCHILDREN, |_, _, r| r.try_copy()).unwrap();
    state.invalidate(a, Some(rect(0, 0, 30, 30))).unwrap();
    assert_region(state.update_region(a).unwrap(), &[rect(0, 0, 30, 30)]);
    assert_eq!(state.begin_paint(a).unwrap(), Some(rect(0, 0, 30, 30)));
    assert!(state.update_region(a).unwrap().is_empty());
    assert_region(state.update_region(parent).unwrap(), &[rect(0, 0, 60, 10), rect(0, 40, 60, 60), rect(0, 10, 10, 40), rect(40, 10, 60, 40)]);
    assert_region(state.paint_region(a).unwrap(), &[rect(0, 0, 30, 30)]);
    state.end_paint(a).unwrap();
    assert_eq!(state.paint_rect(a), Err(WindowError::PaintNotActive));
    assert_eq!(state.end_paint(a), Err(WindowError::PaintNotActive));
}

#[test]
fn a_copyless_move_repaints_the_whole_dialog_and_its_controls() {
    let (mut state, parent, a, _) = dialogs();
    let control = shown(&mut state, Some(a), WS_CHILD, rect(20, 20, 60, 60));
    clean(&mut state);
    state.apply_position(TID, position(a, rect(12, 10, 112, 110), SWP_NOCOPYBITS)).unwrap();
    assert_region(state.update_region(a).unwrap(), &[rect(0, 0, 100, 100)]);
    assert_region(state.update_region(control).unwrap(), &[rect(0, 0, 40, 40)]);
    assert_eq!(paint_next(&mut state).map(|p| p.0), Some(parent));
    assert_eq!(paint_next(&mut state), Some((a, true, true)));
    assert_eq!(paint_next(&mut state), Some((control, true, true)));
}

#[test]
fn a_frame_change_with_valid_bits_repaints_only_the_frame_band() {
    let (mut state, _, a, _) = dialogs();
    state.set_client_rect(a, rect(13, 13, 107, 107)).unwrap();
    let control = shown(&mut state, Some(a), WS_CHILD, rect(20, 20, 60, 60));
    clean(&mut state);
    state.apply_position(TID, position(a, rect(10, 10, 110, 110), SWP_FRAMECHANGED)).unwrap();
    assert!(state.update_region(a).unwrap().is_empty(), "client coverage stays valid");
    assert!(state.update_region(control).unwrap().is_empty());
    assert_eq!(paint_next(&mut state), Some((a, true, true)), "the frame band is owed WM_NCPAINT");
}

#[test]
fn a_shrinking_dialog_crops_its_controls_pending_coverage() {
    let (mut state, _, a, _) = dialogs();
    let control = shown(&mut state, Some(a), WS_CHILD, rect(20, 20, 90, 90));
    clean(&mut state);
    state.invalidate(control, None).unwrap();
    state.apply_position(TID, position(a, rect(10, 10, 60, 60), SWP_NOREDRAW)).unwrap();
    assert_region(state.update_region(control).unwrap(), &[rect(0, 0, 30, 30)]);
}

#[test]
fn closing_a_nested_owned_dialog_repaints_its_owner_through_display_exposure() {
    let mut state = WindowManager::new();
    let owner = shown(&mut state, None, 0, rect(0, 0, 300, 300));
    let first = shown(&mut state, None, WS_POPUP, rect(20, 20, 220, 220));
    let control = shown(&mut state, Some(first), WS_CHILD, rect(10, 10, 60, 60));
    let second = shown(&mut state, None, WS_POPUP, rect(60, 60, 160, 160));
    state.set_popup_owner(first, Some(owner)).unwrap();
    state.set_popup_owner(second, Some(first)).unwrap();
    clean(&mut state);
    state.destroy(second).unwrap();
    // Top-level stacking belongs to the display: nothing is invented here.
    assert!(state.dirty_windows().is_empty());
    // The display reports what it cannot restore, in window coordinates.
    state.expose_compositor_window(first, rect(40, 40, 140, 140)).unwrap();
    assert_region(state.update_region(first).unwrap(), &[rect(40, 40, 140, 140)]);
    assert_region(state.update_region(control).unwrap(), &[rect(30, 30, 50, 50)]);
    assert_eq!(paint_next(&mut state), Some((first, false, true)));
    assert_eq!(paint_next(&mut state).map(|p| p.0), Some(control));
    assert_eq!(paint_next(&mut state), None);
}
