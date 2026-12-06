//! Every hardware entry the retrieval scan selects leaves through one route;
//! a raw record queued behind a pointer message must not strand the input
//! queued after it.
use super::route::{route, Route};
use super::uapi::*;
use super::super::queue_status::PM_REMOVE;
use super::super::rawinput::{RawRegistration, USAGE_GENERIC_MOUSE, USAGE_PAGE_GENERIC, WM_INPUT};
use super::super::{MessageFilter, WinMessage, WindowManager, WindowRect};
use alloc::vec::Vec;

const TID: u64 = 7;
const WM_INPUT_DEVICE_CHANGE: u32 = 0x00fe;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const VK_CONTROL: u64 = 0x11;
const MK_LBUTTON: u32 = 0x0001;

#[test]
fn raw_records_route_as_queued_and_input_messages_take_their_own_processing() {
    assert_eq!(route(WM_INPUT), Some(Route::Raw));
    assert_eq!(route(WM_INPUT_DEVICE_CHANGE), Some(Route::Raw));
    assert_eq!(route(WM_MOUSEMOVE), Some(Route::Mouse));
    assert_eq!(route(WM_LBUTTONDOWN), Some(Route::Mouse));
    assert_eq!(route(WM_KEYDOWN), Some(Route::Keyboard));
    assert_eq!(route(WM_CHAR), Some(Route::Keyboard));
}

/// One retrieval as the hardware stage makes it: select, route, hand over
/// and retire; a declined entry leaves the retrieval to the posted scan.
fn retrieve(state: &mut WindowManager) -> Option<WinMessage> {
    let filter = MessageFilter { hwnd: None, first: 0, last: 0 };
    let Ok((id, message, hardware)) = state.inspect_retrieval_with_flags(TID, filter, 0, PM_REMOVE) else { return None; };
    if hardware && route(message.message).is_none() { return state.peek_posted_with_flags(TID, filter, PM_REMOVE); }
    state.read_selected_for_thread(TID, id, true)
}

#[test]
fn pointer_moves_raw_records_buttons_and_a_later_key_all_retrieve_in_queue_order() {
    let mut state = WindowManager::new();
    let main = state.create(TID, None, 0).unwrap();
    state.set_rect(main, WindowRect { left: 0, top: 0, right: 1280, bottom: 800 }).unwrap();
    state.focus = Some(main);
    state.register_raw_input(&[RawRegistration { usage_page: USAGE_PAGE_GENERIC, usage: USAGE_GENERIC_MOUSE, flags: 0, target: None }]).unwrap();
    for (x, buttons) in [(40, 0), (80, 0), (80, MK_LBUTTON), (80, 0)] {
        let raw = state.post_compositor_pointer(main, x, 720, buttons, 0, 0).unwrap().unwrap();
        assert!(state.deliver_raw_mouse(raw, true));
    }
    state.post_compositor_key(main, WinMessage { hwnd: Some(main), message: WM_KEYDOWN, wparam: VK_CONTROL, lparam: 1 }).unwrap();
    state.post_compositor_key(main, WinMessage { hwnd: Some(main), message: WM_KEYUP, wparam: VK_CONTROL, lparam: 1 }).unwrap();
    let mut got = Vec::new();
    while let Some(message) = retrieve(&mut state) { got.push(message.message); }
    assert_eq!(got, alloc::vec![WM_MOUSEMOVE, WM_INPUT, WM_MOUSEMOVE, WM_INPUT, WM_LBUTTONDOWN, WM_INPUT,
        WM_LBUTTONUP, WM_INPUT, WM_KEYDOWN, WM_KEYUP]);
}
