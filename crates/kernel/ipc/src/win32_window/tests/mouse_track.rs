use super::*;
use alloc::vec;
use crate::win32_window::{WindowId, WindowManager, WindowRect};

fn window() -> WindowId { WindowId::from_raw(4).unwrap() }

const HT_CLIENT: i32 = crate::win32_window::HTCLIENT;

#[test]
fn a_leave_request_with_the_pointer_outside_posts_the_leave_at_once_and_keeps_the_record() {
    let stored = MouseTracking { hwnd: Some(other()), flags: TME_HOVER, hover_time: 9 };
    let (kept, work) = request(stored, window(), TME_LEAVE, 0, 400, None, crate::win32_window::HTNOWHERE);
    assert_eq!((kept, work.posts, work.kill, work.arm), (stored, vec![(window(), WM_MOUSELEAVE)], None, None));
    let (_, work) = request(stored, window(), TME_LEAVE | TME_NONCLIENT, 0, 400, None, crate::win32_window::HTNOWHERE);
    assert_eq!(work.posts, vec![(window(), WM_NCMOUSELEAVE)]);
}

#[test]
fn a_hover_request_takes_the_system_dwell_for_a_default_or_zero_request() {
    let stored = MouseTracking::default();
    for (asked, dwell) in [(HOVER_DEFAULT, 400), (0, 400), (90, 90)] {
        let (record, work) = request(stored, window(), TME_HOVER, asked, 400, Some(window()), HT_CLIENT);
        assert_eq!((record.hover_time, work.arm), (dwell, Some((window(), dwell))));
    }
    let (record, _) = request(stored, window(), TME_LEAVE, 90, 400, Some(window()), HT_CLIENT);
    assert_eq!(record.hover_time, 400, "a request without hover takes the system dwell");
}

#[test]
fn cancelling_the_last_tracked_event_stops_tracking() {
    let stored = MouseTracking { hwnd: Some(window()), flags: TME_LEAVE | TME_HOVER, hover_time: 400 };
    let (record, work) = request(stored, window(), TME_CANCEL | TME_HOVER, 0, 400, Some(window()), HT_CLIENT);
    assert_eq!((record.flags, work), (TME_LEAVE, TrackRequest::default()));
    let (record, work) = request(stored, window(), TME_CANCEL | TME_HOVER | TME_LEAVE, 0, 400, Some(window()), HT_CLIENT);
    assert_eq!((record, work.kill), (MouseTracking::default(), Some(window())));
}

#[test]
fn cancelling_a_window_that_is_not_tracked_leaves_the_record_alone() {
    let stored = MouseTracking { hwnd: Some(other()), flags: TME_LEAVE, hover_time: 1 };
    assert_eq!(request(stored, window(), TME_CANCEL | TME_LEAVE, 0, 400, Some(window()), HT_CLIENT), (stored, TrackRequest::default()));
}

#[test]
fn a_new_request_first_posts_the_leave_the_previous_window_still_owes() {
    let stored = MouseTracking { hwnd: Some(other()), flags: TME_LEAVE, hover_time: 400 };
    let (record, work) = request(stored, window(), TME_LEAVE, 0, 400, Some(window()), HT_CLIENT);
    assert_eq!(work.posts, vec![(other(), WM_MOUSELEAVE)]);
    assert_eq!((work.kill, work.arm), (Some(other()), Some((window(), 400))));
    assert_eq!(record, MouseTracking { hwnd: Some(window()), flags: TME_LEAVE, hover_time: 400 });
    let nc = MouseTracking { flags: TME_LEAVE | TME_NONCLIENT, ..stored };
    let (_, work) = request(nc, window(), TME_HOVER, 0, 400, Some(window()), HT_CLIENT);
    assert_eq!(work.posts, vec![(other(), WM_NCMOUSELEAVE)]);
    let hover_only = MouseTracking { flags: TME_HOVER, ..stored };
    assert!(request(hover_only, window(), TME_LEAVE, 0, 400, Some(window()), HT_CLIENT).1.posts.is_empty(), "no leave was owed");
}

#[test]
fn a_request_over_a_child_of_the_requested_window_tracks_nothing() {
    let stored = MouseTracking { hwnd: Some(window()), flags: TME_HOVER, hover_time: 400 };
    let (record, work) = request(stored, window(), TME_HOVER, 0, 400, Some(other()), HT_CLIENT);
    assert_eq!((record, work.kill, work.arm), (MouseTracking::default(), Some(window()), None));
}

#[test]
fn the_request_hit_tests_the_window_under_the_pointer_not_the_rectangle() {
    let mut w = WindowManager::new();
    let parent = w.create(7, None, 0).unwrap();
    w.set_rect(parent, WindowRect { left: 0, top: 0, right: 100, bottom: 100 }).unwrap();
    w.show(7, parent, true).unwrap();
    let child = w.create(7, Some(parent), 0).unwrap();
    w.set_style_bits(child, crate::win32_window::styles::WS_VISIBLE | crate::win32_window::styles::WS_CHILD, 0).unwrap();
    w.set_rect(child, WindowRect { left: 10, top: 10, right: 50, bottom: 50 }).unwrap();
    w.set_cursor_pos(20, 20, WindowRect { left: 0, top: 0, right: 200, bottom: 200 }, 1);
    let work = w.track_mouse_request(7, parent, TME_LEAVE, 0, 400);
    assert_eq!(work.arm, None, "the pointer sits over the child inside the parent's rectangle");
    assert_eq!(w.mouse_tracking(7), MouseTracking::default());
    let work = w.track_mouse_request(7, child, TME_LEAVE, 0, 400);
    assert_eq!(work.arm, Some((child, 400)));
    w.set_cursor_pos(80, 80, WindowRect { left: 0, top: 0, right: 200, bottom: 200 }, 2);
    let work = w.track_mouse_request(7, parent, TME_LEAVE, 0, 400);
    assert_eq!(work.posts, vec![(child, WM_MOUSELEAVE)], "the child's owed leave goes first");
    assert_eq!(w.mouse_tracking(7).hwnd, Some(parent));
    assert_eq!(w.mouse_tracking(1), MouseTracking::default(), "records are per thread");
}

fn other() -> WindowId { WindowId::from_raw(8).unwrap() }
const HOVER: (i32, i32) = (4, 4);
const HTVSCROLL: i32 = 7;

#[test]
fn a_tick_off_the_tracked_window_posts_the_leave_and_stops_the_timer() {
    let record = MouseTracking { hwnd: Some(window()), flags: TME_LEAVE | TME_HOVER, hover_time: 400 };
    let mut anchor = (10, 10);
    let (left, tick) = tick(record, &mut anchor, Some(other()), crate::win32_window::HTCLIENT, (50, 50), (5, 5), HOVER, 0);
    assert_eq!(tick.posts, vec![(window(), WM_MOUSELEAVE, 0, 0)]);
    assert_eq!(tick.stop, Some(window()));
    assert_eq!(left, MouseTracking::default());
}

#[test]
fn a_nonclient_request_leaves_when_the_pointer_crosses_into_the_client_area() {
    let record = MouseTracking { hwnd: Some(window()), flags: TME_LEAVE | TME_NONCLIENT, hover_time: 400 };
    let mut anchor = (0, 0);
    let (_, stay) = tick(record, &mut anchor, Some(window()), HTVSCROLL, (1, 1), (1, 1), HOVER, 0);
    assert!(stay.posts.is_empty() && stay.stop.is_none(), "still over the nonclient bar");
    let (_, left) = tick(record, &mut anchor, Some(window()), crate::win32_window::HTCLIENT, (1, 1), (1, 1), HOVER, 0);
    assert_eq!(left.posts, vec![(window(), WM_NCMOUSELEAVE, 0, 0)]);
    let client = MouseTracking { flags: TME_LEAVE, ..record };
    let (_, left) = tick(client, &mut anchor, Some(window()), HTVSCROLL, (1, 1), (1, 1), HOVER, 0);
    assert_eq!(left.posts, vec![(window(), WM_MOUSELEAVE, 0, 0)]);
}

#[test]
fn a_rested_pointer_hovers_once_and_a_moved_one_restarts_the_dwell() {
    let record = MouseTracking { hwnd: Some(window()), flags: TME_HOVER | TME_LEAVE, hover_time: 400 };
    let mut anchor = (100, 100);
    let (still, moved) = tick(record, &mut anchor, Some(window()), crate::win32_window::HTCLIENT, (103, 100), (3, 0), HOVER, 0);
    assert!(moved.posts.is_empty());
    assert_eq!((anchor, still.flags), ((103, 100), TME_HOVER | TME_LEAVE));
    let (after, hovered) = tick(still, &mut anchor, Some(window()), crate::win32_window::HTCLIENT, (104, 101), (4, 1), HOVER, 0x9);
    assert_eq!(hovered.posts, vec![(window(), WM_MOUSEHOVER, 0x9, crate::win32_window::mouse_lparam(4, 1))]);
    assert_eq!(after.flags, TME_LEAVE, "hover is reported once; leave tracking stays");
    assert!(hovered.stop.is_none());
    let nc = MouseTracking { flags: TME_HOVER | TME_NONCLIENT, ..record };
    let (_, hovered) = tick(nc, &mut anchor, Some(window()), HTVSCROLL, (104, 101), (4, 1), HOVER, 0);
    assert_eq!(hovered.posts, vec![(window(), WM_NCMOUSEHOVER, HTVSCROLL as u64, crate::win32_window::mouse_lparam(104, 101))]);
    assert_eq!(hovered.stop, Some(window()));
}

#[test]
fn the_tick_takes_the_last_pointer_message_hit_test_for_its_window() {
    let mut w = WindowManager::new();
    let id = w.create(7, None, 0).unwrap();
    w.set_rect(id, WindowRect { left: 0, top: 0, right: 100, bottom: 100 }).unwrap();
    w.show(7, id, true).unwrap();
    w.set_mouse_tracking(7, MouseTracking { hwnd: Some(id), flags: TME_LEAVE | TME_NONCLIENT, hover_time: 400 });
    w.note_mouse_window(7, id, HTVSCROLL, (0, 0));
    assert_eq!(w.mouse_tracking_tick(7, id, HOVER, 0), TrackTick::default(), "the bar the last move was over keeps the request");
    w.note_mouse_window(7, other(), HTVSCROLL, (0, 0));
    let tick = w.mouse_tracking_tick(7, id, HOVER, 0);
    assert_eq!(tick.posts, vec![(id, WM_NCMOUSELEAVE, 0, 0)], "without a matching message the cursor is a client hit");
    assert_eq!(w.mouse_tracking(7), MouseTracking::default());
}

#[test]
fn hover_keys_report_buttons_and_modifiers_down() {
    let mut keys = [0u8; 256];
    assert_eq!(mouse_keys(&keys, false), 0);
    keys[0x01] = 0x80; keys[0x10] = 0x81; keys[0x11] = 0x01;
    assert_eq!(mouse_keys(&keys, false), 0x0001 | 0x0004, "a toggle bit alone is not down");
    assert_eq!(mouse_keys(&keys, true), 0x0002 | 0x0004, "swapped buttons exchange left and right");
}
