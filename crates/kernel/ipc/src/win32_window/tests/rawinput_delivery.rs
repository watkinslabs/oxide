//! Raw records: which process takes one, the `WM_INPUT` it is queued as, the
//! record a retrieval leaves for the raw-data query and the buffered read.
use super::*;
use crate::win32_window::rawinput::*;
use crate::win32_window::{MessageFilter, WindowRect, MK_LBUTTON};

const TID: u64 = 7;
const SINK: u64 = 8;
const WM_MOUSEMOVE: u32 = 0x0200;

fn manager() -> (WindowManager, WindowId, WindowId) {
    let mut state = WindowManager::new();
    let main = state.create(TID, None, 0).unwrap();
    state.set_rect(main, WindowRect { left: 100, top: 100, right: 500, bottom: 400 }).unwrap();
    let sink = state.create(SINK, None, 0).unwrap();
    (state, main, sink)
}

fn register(state: &mut WindowManager, flags: u32, target: Option<WindowId>) {
    state.register_raw_input(&[RawRegistration { usage_page: USAGE_PAGE_GENERIC, usage: USAGE_GENERIC_MOUSE, flags, target }]).unwrap();
}

fn retrieve(state: &mut WindowManager, tid: u64) -> Vec<WinMessage> {
    let filter = MessageFilter { hwnd: None, first: 0, last: 0 };
    let mut out = Vec::new();
    while let Some(message) = state.peek_for_thread(tid, filter, true) { out.push(message); }
    out
}

fn moved(dx: i32, dy: i32) -> RawMouse { MouseTransition { dx, dy, ..MouseTransition::default() }.raw().unwrap() }

#[test]
fn the_foreground_process_takes_a_record_for_any_mouse_registration_and_a_background_one_only_as_a_sink() {
    let (mut state, _, sink) = manager();
    assert_eq!(state.raw_input.admit_mouse(true), None, "a process registered for nothing takes nothing");
    register(&mut state, 0, Some(sink));
    assert_eq!(state.raw_input.admit_mouse(true), Some((Some(sink), RIM_INPUT)));
    assert_eq!(state.raw_input.admit_mouse(false), None);
    register(&mut state, RIDEV_INPUTSINK, Some(sink));
    assert_eq!(state.raw_input.admit_mouse(false), Some((Some(sink), RIM_INPUTSINK)));
}

#[test]
fn a_record_is_queued_as_wm_input_on_the_target_thread_and_its_handle_names_it_after_retrieval() {
    let (mut state, _, sink) = manager();
    register(&mut state, 0, Some(sink));
    assert!(state.deliver_raw_mouse(moved(5, -3), true));
    assert!(state.queue_status(SINK, queue_status::QS_RAWINPUT).unwrap() >> 16 & queue_status::QS_RAWINPUT != 0);
    let messages = retrieve(&mut state, SINK);
    assert_eq!(messages.len(), 1);
    let message = messages[0];
    assert_eq!((message.hwnd, message.message, message.wparam), (Some(sink), WM_INPUT, RIM_INPUT));
    assert_ne!(message.lparam, 0);
    let record = state.raw_record_for_thread(SINK, message.lparam as u64).unwrap();
    assert_eq!((record.mouse.last_x, record.mouse.last_y), (5, -3));
    assert_eq!(state.raw_record_for_thread(SINK, message.lparam as u64 + 1), None, "only the handle retrieved names a record");
    assert_eq!(state.raw_record_for_thread(TID, message.lparam as u64), None, "another thread retrieved nothing");
}

#[test]
fn a_registration_naming_no_window_delivers_to_the_focus_window() {
    let (mut state, main, _) = manager();
    state.set_focus(TID, Some(main)).unwrap();
    register(&mut state, 0, None);
    assert!(state.deliver_raw_mouse(moved(1, 0), true));
    assert_eq!(retrieve(&mut state, TID)[0].hwnd, Some(main));
}

#[test]
fn the_record_bytes_are_rawinput_with_the_header_first() {
    let record = RawRecord::mouse(RawMouse { button_flags: RI_MOUSE_LEFT_BUTTON_DOWN, last_x: -2, last_y: 9, ..RawMouse::default() }, RIM_INPUTSINK);
    let bytes = record.encode();
    assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), RIM_TYPEMOUSE);
    assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), RAWINPUT_BYTES as u32);
    assert_eq!(u64::from_le_bytes(bytes[8..16].try_into().unwrap()), MOUSE_HANDLE);
    assert_eq!(u64::from_le_bytes(bytes[16..24].try_into().unwrap()), RIM_INPUTSINK);
    assert_eq!(u16::from_le_bytes(bytes[28..30].try_into().unwrap()), RI_MOUSE_LEFT_BUTTON_DOWN);
    assert_eq!(i32::from_le_bytes(bytes[36..40].try_into().unwrap()), -2);
    assert_eq!(i32::from_le_bytes(bytes[40..44].try_into().unwrap()), 9);
}

#[test]
fn a_buffered_read_takes_what_fits_in_order_and_reports_the_size_of_what_did_not() {
    let (mut state, _, sink) = manager();
    register(&mut state, 0, Some(sink));
    for dx in 1..=3 { assert!(state.deliver_raw_mouse(moved(dx, 0), true)); }
    assert_eq!(state.first_raw_size_for_thread(SINK), RAWINPUT_BYTES as u32);
    let batch = state.take_raw_for_thread(SINK, 2 * RAWINPUT_BYTES + 4);
    assert_eq!((batch.count, batch.next_size, batch.too_small), (2, RAWINPUT_BYTES as u32, false));
    assert_eq!(batch.bytes.len(), 2 * RAWINPUT_BYTES);
    assert_eq!(i32::from_le_bytes(batch.bytes[RAWINPUT_BYTES + 36..RAWINPUT_BYTES + 40].try_into().unwrap()), 2);
    let rest = state.take_raw_for_thread(SINK, 4 * RAWINPUT_BYTES);
    assert_eq!((rest.count, rest.next_size), (1, RAWINPUT_BYTES as u32), "a read that took some reports one record's size");
    let empty = state.take_raw_for_thread(SINK, 4 * RAWINPUT_BYTES);
    assert_eq!((empty.count, empty.next_size), (0, 0));
    assert_eq!(state.queue_status(SINK, queue_status::QS_RAWINPUT).unwrap() >> 16, 0, "a drained queue holds no raw input");
    assert!(state.deliver_raw_mouse(moved(4, 0), true));
    let small = state.take_raw_for_thread(SINK, RAWINPUT_BYTES - 1);
    assert_eq!((small.count, small.next_size, small.too_small), (0, RAWINPUT_BYTES as u32, true));
}

#[test]
fn pointer_reports_make_raw_records_with_device_deltas_and_button_transitions() {
    let (mut state, main, _) = manager();
    state.post_compositor_pointer(main, 10, 10, 0, 0, 0).unwrap();
    let raw = state.post_compositor_pointer(main, 15, 7, MK_LBUTTON as u32, 0, 0).unwrap().unwrap();
    assert_eq!((raw.last_x, raw.last_y, raw.button_flags), (5, -3, RI_MOUSE_LEFT_BUTTON_DOWN));
    let raw = state.post_compositor_pointer(main, 15, 7, 0, 120, 0).unwrap().unwrap();
    assert_eq!((raw.last_x, raw.button_flags, raw.button_data), (0, RI_MOUSE_LEFT_BUTTON_UP | RI_MOUSE_WHEEL, 120));
    assert_eq!(state.post_compositor_pointer(main, 15, 7, 0, 0, 0).unwrap(), None, "an unchanged report makes no record");
}

#[test]
fn relative_motion_moves_the_cursor_inside_the_clip_and_reports_the_device_motion() {
    let (mut state, main, _) = manager();
    state.post_compositor_pointer(main, 200, 150, 0, 0, 0).unwrap();
    retrieve(&mut state, TID);
    let screen = WindowRect { left: 0, top: 0, right: 1280, bottom: 800 };
    assert!(state.clip_cursor(Some(WindowRect { left: 300, top: 250, right: 301, bottom: 251 }), screen, 0));
    assert_eq!(state.cursor_pos(), (300, 250));
    retrieve(&mut state, TID);
    let raw = state.post_compositor_motion(main, (40, -12), (37, -11)).unwrap().unwrap();
    assert_eq!((raw.last_x, raw.last_y), (37, -11));
    assert_eq!(state.cursor_pos(), (300, 250), "the clip holds the cursor");
    assert!(retrieve(&mut state, TID).iter().all(|message| message.message != WM_MOUSEMOVE), "a cursor that did not move posts no motion");
    assert!(state.clip_cursor(None, screen, 0));
    state.post_compositor_motion(main, (3, 4), (3, 4)).unwrap();
    assert_eq!(state.cursor_pos(), (303, 254));
    assert_eq!(retrieve(&mut state, TID).iter().filter(|message| message.message == WM_MOUSEMOVE).count(), 1);
}

#[test]
fn an_absolute_report_outside_the_clip_is_held_at_its_edge() {
    let (mut state, main, _) = manager();
    let screen = WindowRect { left: 0, top: 0, right: 1280, bottom: 800 };
    assert!(state.clip_cursor(Some(WindowRect { left: 150, top: 150, right: 160, bottom: 160 }), screen, 0));
    let raw = state.post_compositor_pointer(main, 200, 0, 0, 0, 0).unwrap().unwrap();
    assert_eq!(state.cursor_pos(), (159, 150));
    assert_eq!((raw.last_x, raw.last_y), (300 - 150, 100 - 150), "the raw delta is the report's distance from the cursor before the clip");
}

#[test]
fn no_legacy_withholds_the_pointer_messages_but_not_the_cursor() {
    let (mut state, main, sink) = manager();
    register(&mut state, RIDEV_NOLEGACY, Some(sink));
    state.post_compositor_pointer(main, 20, 30, MK_LBUTTON as u32, 0, 0).unwrap();
    assert!(retrieve(&mut state, TID).is_empty());
    assert_eq!(state.cursor_pos(), (120, 130));
}

#[test]
fn the_desktop_dispatch_hands_a_record_to_the_foreground_and_to_background_sinks() {
    let (mut foreground, _, fg_target) = manager();
    let (mut background, _, bg_target) = manager();
    let (mut deaf, _, deaf_target) = manager();
    register(&mut foreground, 0, Some(fg_target));
    register(&mut background, RIDEV_INPUTSINK, Some(bg_target));
    register(&mut deaf, 0, Some(deaf_target));
    let mut processes = [&mut background, &mut foreground, &mut deaf];
    assert_eq!(dispatch_mouse(&[false, true, false], 0, |index, foreground| processes[index].deliver_raw_mouse(moved(2, 2), foreground)), alloc::vec![0, 1]);
    assert_eq!(retrieve(&mut foreground, SINK)[0].wparam, RIM_INPUT);
    assert_eq!(retrieve(&mut background, SINK)[0].wparam, RIM_INPUTSINK);
    assert!(retrieve(&mut deaf, SINK).is_empty());
}

#[test]
fn with_no_foreground_flagged_the_holder_of_the_input_stands_in() {
    let (mut first, _, first_target) = manager();
    let (mut holder, _, holder_target) = manager();
    register(&mut first, 0, Some(first_target));
    register(&mut holder, 0, Some(holder_target));
    let mut processes = [&mut first, &mut holder];
    assert_eq!(dispatch_mouse(&[false, false], 1, |index, foreground| processes[index].deliver_raw_mouse(moved(1, 1), foreground)), alloc::vec![1]);
}

/// One desktop window state shared by two processes, each entered in turn as
/// the live dispatch does: the foreground process's registration takes the
/// record on its own thread, and the other process's registration on the same
/// desktop neither takes it nor sees the foreground one's.
#[test]
fn processes_sharing_a_desktop_each_answer_their_own_registration() {
    use alloc::sync::Arc;
    let desktop = Arc::new(crate::win32_window::DesktopWindows::new(crate::win32_window::handle_space::FIRST_OWNER_BLOCK));
    let (game, other) = (crate::win32_window::WindowView::new(Arc::clone(&desktop)), crate::win32_window::WindowView::new(Arc::clone(&desktop)));
    let game_target = { let mut state = game.lock(); let target = state.create(TID, None, 0).unwrap(); register(&mut state, 0, Some(target)); target };
    let other_target = { let mut state = other.lock(); let target = state.create(SINK, None, 0).unwrap(); register(&mut state, 0, Some(target)); target };
    let views = [&other, &game];
    assert_eq!(dispatch_mouse(&[false, true], 0, |index, foreground| views[index].lock().deliver_raw_mouse(moved(3, 3), foreground)), alloc::vec![1]);
    let got = retrieve(&mut game.lock(), TID);
    assert_eq!((got.len(), got[0].hwnd, got[0].wparam), (1, Some(game_target), RIM_INPUT));
    assert!(retrieve(&mut other.lock(), SINK).is_empty(), "{other_target:?} took another process's record");
}
