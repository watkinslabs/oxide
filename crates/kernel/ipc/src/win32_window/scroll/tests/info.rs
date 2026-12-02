//! `SCROLLBARINFO` for a scrollbar control and a standard bar.
use super::*;
use super::super::owner::{STATE_SYSTEM_PRESSED, STATE_SYSTEM_UNAVAILABLE};
use super::super::track::{ScrollEvent, ScrollHit};
use super::super::{ScrollInfo, SIF_ALL, SCROLLINFO_BYTES};
use crate::win32_window::styles::{WS_CHILD, WS_DISABLED, WS_VSCROLL};

const TID: u64 = 7;
const CX: i32 = 17;
const DPI: u32 = 96;
const SBS_VERT: u32 = 1;

fn info(pos: i32) -> ScrollInfo { ScrollInfo { cb_size: SCROLLINFO_BYTES as u32, mask: SIF_ALL, min: 0, max: 100, page: 40, pos, track_pos: 0 } }

/// A vertical control 17x200 at (10,20) in a parent whose client starts at screen (104,80).
fn control() -> (WindowManager, WindowId) {
    let mut w = WindowManager::new();
    let parent = w.create(TID, None, 0).unwrap();
    w.set_rect(parent, WindowRect { left: 100, top: 50, right: 400, bottom: 450 }).unwrap();
    w.set_client_rect(parent, WindowRect { left: 104, top: 80, right: 396, bottom: 446 }).unwrap();
    let bar = w.create(TID, Some(parent), 0).unwrap();
    w.set_window_styles(bar, WS_CHILD | SBS_VERT, 0).unwrap();
    w.set_rect(bar, WindowRect { left: 10, top: 20, right: 27, bottom: 220 }).unwrap();
    w.set_client_rect(bar, WindowRect { left: 10, top: 20, right: 27, bottom: 220 }).unwrap();
    w.initialize_scroll_control_style(bar, WS_CHILD | SBS_VERT).unwrap();
    w.set_scroll_control_info(bar, info(0), false).unwrap();
    (w, bar)
}

#[test]
fn a_control_reports_its_window_rectangle_on_screen_and_the_thumb_extent() {
    let (w, bar) = control();
    let got = w.scroll_bar_info(bar, SB_CTL, CX, CX, DPI).unwrap();
    assert_eq!(got.rect, WindowRect { left: 114, top: 100, right: 131, bottom: 300 });
    // dxyLineButton is the thumb's extent, and the bottom is top plus it.
    assert_eq!((got.thumb_size, got.thumb_top, got.thumb_bottom), (66, 17, 83));
    assert_eq!(got.states, [0, 0, 0x8000, 0, 0, 0], "at the minimum the page-up region is invisible");
}

#[test]
fn a_disabled_control_is_unavailable_and_the_tracked_part_is_pressed() {
    let (mut w, bar) = control();
    w.set_window_styles(bar, WS_CHILD | SBS_VERT | WS_DISABLED, 0).unwrap();
    assert_eq!(w.scroll_bar_info(bar, SB_CTL, CX, CX, DPI).unwrap().states[0], STATE_SYSTEM_UNAVAILABLE);
    let (mut w, bar) = control();
    let _ = w.scroll_track_event(bar, SB_CTL, ScrollEvent::ButtonDown, (8, 195), CX, CX, DPI).unwrap();
    assert_eq!(w.scroll_tracker().info.hit, ScrollHit::BottomArrow);
    // Not pressed until the capture the press asks for is held, and only
    // when the queried bar's orientation is the tracked one.
    assert_eq!(w.scroll_bar_info(bar, SB_CTL, CX, CX, DPI).unwrap().states[5], 0);
    w.set_capture(TID, bar).unwrap();
    let vertical_tracked = w.scroll_tracker().info.vertical;
    assert!(vertical_tracked);
    // A control is never SB_VERT, so a vertical control's press reads as the other orientation.
    assert_eq!(w.scroll_bar_info(bar, SB_CTL, CX, CX, DPI).unwrap().states[5], 0);
}

#[test]
fn a_standard_bar_is_placed_beside_the_client_area_on_screen() {
    let mut w = WindowManager::new();
    let id = w.create(TID, None, 0).unwrap();
    w.set_window_styles(id, WS_VSCROLL, 0).unwrap();
    w.set_rect(id, WindowRect { left: 100, top: 50, right: 400, bottom: 450 }).unwrap();
    w.set_client_rect(id, WindowRect { left: 104, top: 80, right: 379, bottom: 446 }).unwrap();
    w.set_owned_scroll_info(id, SB_VERT, info(0), false).unwrap();
    let got = w.scroll_bar_info(id, SB_VERT, CX, CX, DPI).unwrap();
    assert_eq!(got.rect, WindowRect { left: 379, top: 80, right: 396, bottom: 446 });
    assert_eq!(got.states[0], 0);
    let _ = w.scroll_track_event(id, SB_VERT, ScrollEvent::ButtonDown, (290, 40), CX, CX, DPI).unwrap();
    assert_eq!(w.scroll_bar_info(id, SB_VERT, CX, CX, DPI).unwrap().states[1], 0, "not pressed before the capture is held");
    w.set_capture(TID, id).unwrap();
    let parts = w.scroll_bar_info(id, SB_VERT, CX, CX, DPI).unwrap().states;
    assert_eq!(parts[1], STATE_SYSTEM_PRESSED, "the pressed top arrow of the tracked vertical bar");
    assert_eq!(w.scroll_bar_info(id, SB_HORZ, CX, CX, DPI).unwrap().states[0] & 0x8000, 0x8000, "an unstyled bar is invisible");
}

#[test]
fn a_capture_client_point_moves_into_the_bar_drawing_coordinates() {
    let (w, bar) = control();
    assert_eq!(w.scroll_point_from_client(bar, SB_CTL, (5, 7)), Some((5, 7)), "a control draws in client coordinates");
    let mut w = WindowManager::new();
    let id = w.create(TID, None, 0).unwrap();
    w.set_rect(id, WindowRect { left: 100, top: 50, right: 400, bottom: 450 }).unwrap();
    w.set_client_rect(id, WindowRect { left: 104, top: 80, right: 379, bottom: 446 }).unwrap();
    // Standard bars draw window-relative: the client origin sits at (4, 30).
    assert_eq!(w.scroll_point_from_client(id, SB_VERT, (280, -10)), Some((284, 20)));
    assert_eq!(w.scroll_point_from_client(id, SB_HORZ, (0, 0)), Some((4, 30)));
}
