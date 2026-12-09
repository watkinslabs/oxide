//! Pointer tracking of scroll bars: control and standard bars, every event
//! answered with the owner effects in reference order.
use alloc::vec;
use alloc::vec::Vec;
use super::track::*;
use super::track::ScrollEffect::*;
use super::{ScrollInfo, SB_CTL, SB_HORZ, SB_VERT, SIF_ALL, SIF_TRACKPOS, SCROLLINFO_BYTES};
use crate::win32_window::{WindowId, WindowManager, WindowRect, DefaultAction, WM_NCHITTEST};
use crate::win32_window::nonclient_menu as nc;
use crate::win32_window::styles::{WS_CHILD, WS_HSCROLL, WS_VSCROLL};

const TID: u64 = 7;
const CX: i32 = 17;
const DPI: u32 = 96;
const SBS_VERT: u32 = 1;

fn info(max: i32, page: u32, pos: i32) -> ScrollInfo {
    ScrollInfo { cb_size: SCROLLINFO_BYTES as u32, mask: SIF_ALL, min: 0, max, page, pos, track_pos: 0 }
}

/// A 17x200 vertical scrollbar control, range 0..100, page 10, at `pos`.
fn control(pos: i32) -> (WindowManager, WindowId) {
    let mut w = WindowManager::new();
    let parent = w.create(TID, None, 0).unwrap();
    let bar = w.create(TID, Some(parent), 0).unwrap();
    w.set_window_styles(bar, WS_CHILD | SBS_VERT, 0).unwrap();
    for id in [parent, bar] {
        w.set_rect(id, WindowRect { left: 0, top: 0, right: 17, bottom: 200 }).unwrap();
        w.set_client_rect(id, WindowRect { left: 0, top: 0, right: 17, bottom: 200 }).unwrap();
    }
    w.initialize_scroll_control_style(bar, WS_CHILD | SBS_VERT).unwrap();
    w.set_scroll_control_info(bar, info(100, 10, pos), false).unwrap();
    (w, bar)
}

fn event(w: &mut WindowManager, bar: WindowId, kind: i32, ev: ScrollEvent, pt: (i32, i32)) -> Vec<ScrollEffect> {
    w.scroll_track_event(bar, kind, ev, pt, CX, CX, DPI).unwrap()
}

fn notifies(fx: &[ScrollEffect]) -> Vec<(u32, u64)> {
    fx.iter().filter_map(|e| match *e { Notify { message, wparam } => Some((message, wparam)), _ => None }).collect()
}

fn draws(fx: &[ScrollEffect]) -> Vec<(ScrollHit, bool, bool)> {
    fx.iter().filter_map(|e| match *e { Draw { hit, arrows, interior, .. } => Some((hit, arrows, interior)), _ => None }).collect()
}

#[test]
fn geometry_uses_the_committed_position() {
    let (w, bar) = control(0);
    let (g, _) = w.scroll_bar_geometry(bar, SB_CTL, CX, CX, DPI).unwrap();
    assert_eq!((g.vertical, g.arrow_size, g.thumb_pos, g.thumb_size), (true, 17, 17, 17));
    assert_eq!(hit_test(&g, (8, 3), false), ScrollHit::TopArrow);
    assert_eq!(hit_test(&g, (8, 20), false), ScrollHit::Thumb);
    assert_eq!(hit_test(&g, (8, 100), false), ScrollHit::BottomRect);
    assert_eq!(hit_test(&g, (8, 199), false), ScrollHit::BottomArrow);
    assert_eq!(hit_test(&g, (30, 100), false), ScrollHit::Nowhere);
}

#[test]
fn arrow_click_sends_line_down_then_repeats_and_ends() {
    let (mut w, bar) = control(0);
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::ButtonDown, (8, 195));
    let info = w.scroll_tracker().info;
    assert_eq!(fx, vec![HideCaret, SetCapture,
        Draw { hit: ScrollHit::BottomArrow, arrows: true, interior: false, info, moving: false },
        Notify { message: WM_VSCROLL, wparam: SB_LINEDOWN }, SetTimer { delay: SCROLL_FIRST_DELAY }]);
    w.set_capture(TID, bar).unwrap();
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::Timer, (0, 0));
    assert_eq!(notifies(&fx), vec![(WM_VSCROLL, SB_LINEDOWN)]);
    assert!(fx.contains(&SetTimer { delay: SCROLL_REPEAT_DELAY }));
    // Leaving the arrow stops the repeat without another notification.
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::MouseMove, (8, 100));
    assert!(notifies(&fx).is_empty());
    assert!(fx.contains(&KillTimer));
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::ButtonUp, (8, 100));
    assert_eq!(fx.first(), Some(&ReleaseCapture));
    assert_eq!(notifies(&fx), vec![(WM_VSCROLL, SB_ENDSCROLL)]);
    assert_eq!(draws(&fx).last(), Some(&(ScrollHit::Nowhere, true, true)));
    assert_eq!(w.scroll_tracker().info.hit, ScrollHit::Nowhere);
    // A timer after the release is ignored.
    assert!(event(&mut w, bar, SB_CTL, ScrollEvent::Timer, (0, 0)).is_empty());
}

#[test]
fn page_areas_send_page_codes() {
    let (mut w, bar) = control(0);
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::ButtonDown, (8, 100));
    assert_eq!(notifies(&fx), vec![(WM_VSCROLL, SB_PAGEDOWN)]);
    assert_eq!(draws(&fx), vec![(ScrollHit::BottomRect, false, true)]);
    let (mut w, bar) = control(50);
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::ButtonDown, (8, 50));
    assert_eq!(notifies(&fx), vec![(WM_VSCROLL, SB_PAGEUP)]);
    assert_eq!(notifies(&event(&mut w, bar, SB_CTL, ScrollEvent::ButtonUp, (8, 50))), vec![(WM_VSCROLL, SB_ENDSCROLL)]);
}

#[test]
fn thumb_drag_tracks_then_reports_position_and_end() {
    let (mut w, bar) = control(0);
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::ButtonDown, (8, 20));
    assert_eq!(notifies(&fx), vec![(WM_VSCROLL, scroll_wparam(SB_THUMBTRACK, 0))]);
    assert!(w.scroll_tracker().moving_thumb);
    w.set_capture(TID, bar).unwrap();
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::MouseMove, (8, 100));
    // 80 of 149 track pixels over a range of 91.
    assert_eq!(notifies(&fx), vec![(WM_VSCROLL, SB_THUMBTRACK | 49 << 16)]);
    let Some(Draw { info, moving: true, .. }) = fx.iter().find(|e| matches!(e, Draw { .. })).copied() else { panic!("no thumb draw") };
    assert_eq!((info.win, info.thumb_pos, info.thumb_val), (Some(bar), 97, 49));
    let (g, _) = w.scroll_bar_geometry(bar, SB_CTL, CX, CX, DPI).unwrap();
    assert_eq!(drawn_thumb_pos(&g, info, true, bar, SB_CTL), 97);
    let mut query = ScrollInfo { mask: SIF_TRACKPOS, ..info_query() };
    w.get_owned_scroll_info(bar, SB_CTL, &mut query).unwrap();
    assert_eq!(query.track_pos, 49, "SIF_TRACKPOS reads the dragged value");
    // An unmoved pointer sends nothing more.
    assert!(notifies(&event(&mut w, bar, SB_CTL, ScrollEvent::MouseMove, (8, 100))).is_empty());
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::ButtonUp, (8, 100));
    assert_eq!(notifies(&fx), vec![(WM_VSCROLL, SB_THUMBPOSITION | 49 << 16), (WM_VSCROLL, SB_ENDSCROLL)]);
    let mut query = ScrollInfo { mask: SIF_TRACKPOS, ..info_query() };
    w.get_owned_scroll_info(bar, SB_CTL, &mut query).unwrap();
    assert_eq!(query.track_pos, 0, "tracking ended");
    assert!(!w.scroll_tracker().moving_thumb);
}

fn info_query() -> ScrollInfo { ScrollInfo { cb_size: SCROLLINFO_BYTES as u32, mask: 0, min: 0, max: 0, page: 0, pos: 0, track_pos: 0 } }

#[test]
fn tabstop_control_takes_focus_and_sizebox_only_captures() {
    let (mut w, bar) = control(0);
    w.set_style_bits(bar, crate::win32_window::styles::WS_TABSTOP, 0).unwrap();
    let fx = event(&mut w, bar, SB_CTL, ScrollEvent::ButtonDown, (8, 3));
    assert_eq!(&fx[..3], &[HideCaret, SetFocus, SetCapture]);
    assert_eq!(notifies(&fx), vec![(WM_VSCROLL, SB_LINEUP)]);
    let (mut w, bar) = control(0);
    w.set_style_bits(bar, 0x0008, 0).unwrap();
    assert_eq!(event(&mut w, bar, SB_CTL, ScrollEvent::ButtonDown, (8, 3)), vec![HideCaret, SetCapture]);
    assert_eq!(event(&mut w, bar, SB_CTL, ScrollEvent::ButtonUp, (8, 3)), vec![ReleaseCapture]);
}

/// A 200x150 top-level window with both standard bars, client 183x133.
fn framed() -> (WindowManager, WindowId) {
    let mut w = WindowManager::new();
    let id = w.create(TID, None, 0).unwrap();
    w.set_window_styles(id, WS_VSCROLL | WS_HSCROLL, 0).unwrap();
    w.set_rect(id, WindowRect { left: 0, top: 0, right: 200, bottom: 150 }).unwrap();
    w.set_client_rect(id, WindowRect { left: 0, top: 0, right: 183, bottom: 133 }).unwrap();
    for bar in [SB_HORZ, SB_VERT] { w.set_owned_scroll_info(id, bar, info(100, 10, 0), false).unwrap(); }
    (w, id)
}

fn screen(x: i32, y: i32) -> i64 { ((x as u16 as u64) | ((y as u16 as u64) << 16)) as i64 }

#[test]
fn nonclient_hit_test_names_each_standard_bar_and_the_size_box() {
    let (w, id) = framed();
    let hit = |x, y| match w.default_action(id, WM_NCHITTEST, 0, screen(x, y)) { Some(DefaultAction::NonclientHitTest { fallback }) => fallback, other => panic!("{other:?}") };
    assert_eq!(hit(50, 50), nc::HTCLIENT as i64);
    assert_eq!(hit(190, 50), nc::HTVSCROLL as i64);
    assert_eq!(hit(50, 140), nc::HTHSCROLL as i64);
    assert_eq!(hit(190, 140), nc::HTSIZE as i64);
    assert_eq!(hit(250, 50), nc::HTNOWHERE as i64);
}

#[test]
fn nonclient_press_becomes_scroll_command_and_tracking() {
    let (w, id) = framed();
    assert_eq!(nc::nc_button_sys_command(nc::HTVSCROLL), Some(nc::SC_VSCROLL + 7));
    assert_eq!(nc::nc_button_sys_command(nc::HTHSCROLL), Some(nc::SC_HSCROLL + 6));
    assert_eq!(w.default_action(id, crate::win32_window::def_proc::uapi::WM_NCLBUTTONDBLCLK, nc::HTVSCROLL as u64, screen(190, 50)),
        Some(DefaultAction::Send { target: id, message: nc::WM_SYSCOMMAND, wparam: (nc::SC_VSCROLL + 7) as u64, lparam: screen(190, 50), answer: false }));
    let command = |wparam: u32| w.default_action(id, nc::WM_SYSCOMMAND, wparam as u64, screen(190, 50));
    assert_eq!(command(nc::SC_VSCROLL + 7), Some(DefaultAction::TrackScroll { bar: SB_VERT }));
    assert_eq!(command(nc::SC_HSCROLL + 6), Some(DefaultAction::TrackScroll { bar: SB_HORZ }));
    assert_eq!(command(nc::SC_VSCROLL), Some(DefaultAction::Return(0)), "a command not from a bar press tracks nothing");
}

#[test]
fn nonclient_hover_reaches_the_tracker_for_the_bar_it_names() {
    let (w, id) = framed();
    let hover = |message, wparam| w.default_action(id, message, wparam, screen(190, 50));
    assert_eq!(hover(0x00a0, nc::HTVSCROLL as u64), Some(DefaultAction::ScrollHover { horizontal: false, vertical: true, leave: false }));
    assert_eq!(hover(0x00a0, nc::HTHSCROLL as u64), Some(DefaultAction::ScrollHover { horizontal: true, vertical: false, leave: false }));
    assert_eq!(hover(0x00a0, nc::HTCLIENT as u64), Some(DefaultAction::Return(0)));
    assert_eq!(hover(WM_NCMOUSELEAVE, 0), Some(DefaultAction::ScrollHover { horizontal: true, vertical: true, leave: true }));
    // Hover over a bar the nonclient paint has not drawn arms leave tracking only.
    let (mut w, id) = framed();
    let fx = event(&mut w, id, SB_VERT, ScrollEvent::NcMouseMove, (190, 50));
    assert_eq!(fx, vec![TrackLeave { nonclient: true }]);
    // Hover over a painted standard bar redraws it unpressed and arms leave tracking.
    w.set_standard_scroll_painted(id, SB_VERT, true);
    let fx = event(&mut w, id, SB_VERT, ScrollEvent::NcMouseMove, (190, 50));
    assert_eq!(fx.first(), Some(&TrackLeave { nonclient: true }));
    assert_eq!(draws(&fx), vec![(ScrollHit::BottomRect, true, true)]);
    assert_eq!(draws(&event(&mut w, id, SB_VERT, ScrollEvent::NcMouseLeave, (0, 0))), vec![(ScrollHit::Nowhere, true, true)]);
    assert!(event(&mut w, id, SB_VERT, ScrollEvent::MouseLeave, (0, 0)).is_empty(), "a client leave is not a standard bar's");
    // The next WM_NCPAINT clears the record for each styled bar.
    w.clear_standard_scroll_painted(id);
    assert!(!w.owned_scroll_state(id, SB_VERT).unwrap().painted);
    assert!(draws(&event(&mut w, id, SB_VERT, ScrollEvent::NcMouseLeave, (0, 0))).is_empty());
}

#[test]
fn standard_bar_arrow_notifies_its_own_window() {
    let (mut w, id) = framed();
    let (g, _) = w.scroll_bar_geometry(id, SB_VERT, CX, CX, DPI).unwrap();
    assert_eq!(g.rect, WindowRect { left: 183, top: 0, right: 200, bottom: 133 });
    let pt = w.scroll_point_from_screen(id, SB_VERT, (190, 125)).unwrap();
    assert_eq!(pt, (190, 125));
    let fx = event(&mut w, id, SB_VERT, ScrollEvent::ButtonDown, pt);
    assert_eq!(notifies(&fx), vec![(WM_VSCROLL, SB_LINEDOWN)]);
    assert!(!fx.contains(&SetFocus), "only a control takes focus");
    let pt = w.scroll_point_from_screen(id, SB_HORZ, (5, 140)).unwrap();
    let (mut w, id) = framed();
    assert_eq!(notifies(&event(&mut w, id, SB_HORZ, ScrollEvent::ButtonDown, pt)), vec![(WM_HSCROLL, SB_LINEUP)]);
}

#[test]
fn leave_tracking_arms_once_per_window_and_kind() {
    use crate::win32_window::mouse_track::{MouseTracking, TME_LEAVE, TME_NONCLIENT};
    let (_, id) = control(0);
    let none = MouseTracking::default();
    let client = MouseTracking { hwnd: Some(id), flags: TME_LEAVE, hover_time: 0 };
    assert!(leave_needs_arm(none, id, false));
    assert!(!leave_needs_arm(client, id, false));
    assert!(leave_needs_arm(client, id, true));
    assert!(!leave_needs_arm(MouseTracking { flags: TME_LEAVE | TME_NONCLIENT, ..client }, id, true));
}

#[test]
fn tracking_a_standard_bar_allocates_its_state() {
    let mut w = WindowManager::new();
    let id = w.create(TID, None, 0).unwrap();
    w.set_window_styles(id, WS_VSCROLL, 0).unwrap();
    w.set_rect(id, WindowRect { left: 0, top: 0, right: 200, bottom: 150 }).unwrap();
    w.set_client_rect(id, WindowRect { left: 0, top: 0, right: 183, bottom: 150 }).unwrap();
    let mut query = ScrollInfo { mask: SIF_ALL, ..info_query() };
    assert!(!w.get_owned_scroll_info(id, SB_VERT, &mut query).unwrap());
    let _ = event(&mut w, id, SB_VERT, ScrollEvent::NcMouseMove, (190, 50));
    assert!(w.get_owned_scroll_info(id, SB_VERT, &mut query).unwrap());
    assert_eq!((query.min, query.max), (0, 100));
}
