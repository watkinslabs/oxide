use super::*;
use alloc::vec::Vec;
use ipc::win32_window::styles::{WS_CHILD, WS_POPUP};

#[test]
fn set_active_window_admits_top_levels_answers_children_and_refuses_no_window() {
    assert_eq!(admit(0, None, 7), Ok(Admit::Activate(None)));
    assert_eq!(admit(5, None, 7), Err(ERROR_INVALID_WINDOW_HANDLE));
    assert_eq!(admit(5, Some(WS_CHILD), 7), Ok(Admit::Answer(7)), "a pure child answers the active window");
    assert_eq!(admit(5, Some(WS_CHILD | WS_POPUP), 7), Ok(Admit::Activate(Some(5))));
    assert_eq!(admit(5, Some(0), 0), Ok(Admit::Activate(Some(5))));
}

#[test]
fn the_foreground_follows_the_process_holding_the_active_window() {
    let mut flags = [true, false, false];
    foreground(flags.iter_mut(), 2, true);
    assert_eq!(flags, [false, false, true]);
    foreground(flags.iter_mut(), 1, false);
    assert_eq!(flags, [false, false, true], "a process losing activation takes nothing from another");
    foreground(flags.iter_mut(), 2, false);
    assert_eq!(flags, [false, false, false]);
}

#[test]
fn set_focus_activates_the_top_of_a_child_chain_first() {
    let mut state = WindowManager::new();
    let top = state.create(1, None, 0).unwrap();
    let child = state.create(1, Some(top), 0).unwrap();
    state.set_window_styles(child, WS_CHILD, 0).unwrap();
    let grandchild = state.create(1, Some(child), 0).unwrap();
    state.set_window_styles(grandchild, WS_CHILD, 0).unwrap();
    assert_eq!(focus_top(&state, grandchild), Some(top));
    assert_eq!(state.active_window(), None);
    assert_eq!(activate_focus_top(&mut state, grandchild), Ok(true));
    assert_eq!(state.active_window(), Some(top));
    let mut messages = Vec::new();
    while let Some(message) = state.peek_for_thread(1, ipc::win32_window::MessageFilter { hwnd: None, first: 0, last: 0 }, true) { messages.push(message.message); }
    assert!(messages.contains(&ipc::win32_window::WM_NCACTIVATE), "{messages:x?}");
    let orphan = state.create(1, None, 0).unwrap();
    state.set_window_styles(orphan, WS_CHILD, 0).unwrap();
    assert_eq!(focus_top(&state, orphan), None, "a parentless pure child has no top to activate");
}

#[test]
fn a_mouse_activation_reports_a_click() {
    const WM_ACTIVATE: u32 = 0x0006;
    const WA_CLICKACTIVE: u64 = 2;
    let mut state = WindowManager::new();
    let top = state.create(1, None, 0).unwrap();
    state.activate(top, true, true).unwrap();
    let mut activate = None;
    while let Some(message) = state.peek_for_thread(1, ipc::win32_window::MessageFilter { hwnd: None, first: 0, last: 0 }, true) {
        if message.message == WM_ACTIVATE { activate = Some(message.wparam); }
    }
    assert_eq!(activate.map(|wparam| wparam & 0xffff), Some(WA_CLICKACTIVE));
}
