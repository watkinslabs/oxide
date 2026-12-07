//! The message-only top window record: the real window HWND_MESSAGE names,
//! parent of the message-only windows, in no sibling set, never moved.
use super::*;
use alloc::vec;
use crate::win32_window::handle_space::owner_block;
use crate::win32_window::styles::{GW_CHILD, GW_HWNDNEXT, GW_OWNER};
/// A per-monitor-aware context value, as the roots are created with.
const DPI_CONTEXT_FIXTURE: u32 = 0x22;
/// Stands in for the user atom the `Message` class name holds.
const MESSAGE_ATOM: u16 = 0xc01d;
const SCREEN: WindowRect = WindowRect { left: 0, top: 0, right: 1024, bottom: 768 };

/// A desktop's window state with both roots, one top-level window and two
/// message-only windows created in that order.
fn scene() -> (WindowManager, WindowId, WindowId, WindowId, WindowId, WindowId) {
    let mut state = WindowManager::new_in_block(owner_block(0));
    let desktop = state.create_desktop_root(SCREEN, DPI_CONTEXT_FIXTURE).unwrap();
    let message = state.create_message_root(MESSAGE_ATOM, DPI_CONTEXT_FIXTURE).unwrap();
    let top = state.create(7, None, 0).unwrap();
    let first = state.create(7, None, 0).unwrap();
    let second = state.create(7, None, 0).unwrap();
    for id in [first, second] { state.set_message_only(id).unwrap(); }
    (state, desktop, message, top, first, second)
}

#[test]
fn the_message_root_is_a_threadless_invisible_message_class_record() {
    let (mut state, desktop, message, ..) = scene();
    let record = state.get(message).unwrap();
    assert_eq!((record.owner_tid, record.parent, record.class_atom), (THREADLESS, None, Some(MESSAGE_ATOM)));
    assert_eq!(record.style, MESSAGE_ROOT_STYLE);
    assert!(record.message_root && !record.desktop_root && !record.is_visible() && record.is_root());
    assert_eq!(state.rect(message), Some(MESSAGE_ROOT_RECT));
    assert_eq!(record.client_rect, Some(MESSAGE_ROOT_RECT));
    assert_eq!(state.message_root(), Some(message));
    assert_ne!(message, desktop);
    assert!(state.queue_process(THREADLESS).is_none(), "no thread, no queue");
    assert_eq!(state.create_message_root(MESSAGE_ATOM, DPI_CONTEXT_FIXTURE), Err(WindowError::InvalidParent));
    assert_eq!(state.set_message_only(message), Err(WindowError::InvalidParent), "a root is never message-only");
}

#[test]
fn neither_root_is_in_a_sibling_set_and_the_message_root_parents_the_message_windows() {
    let (state, desktop, message, top, first, second) = scene();
    assert_eq!(state.hwnd_list(HwndListFilter { window: None, children: false, thread: 0 }), vec![top]);
    assert_eq!(state.message_windows(), vec![first, second]);
    assert_eq!(state.sibling_set_of(message), vec![message]);
    assert_eq!(state.sibling_set_of(first), vec![first, second]);
    assert_eq!(state.ancestor(first, GA_PARENT), Some(message));
    assert_eq!(state.ancestor(top, GA_PARENT), Some(desktop));
    assert_eq!(state.ancestor(first, GA_ROOT), Some(first));
    assert_eq!(state.ancestor(message, GA_PARENT), None);
    assert_eq!(state.ancestor(desktop, GA_PARENT), None);
    assert_eq!(state.window_relative(message, GW_CHILD), Some(second), "top of the message-only set");
    assert_eq!(state.window_relative(message, GW_HWNDNEXT), None);
    assert_eq!(state.window_relative(message, GW_OWNER), None);
    assert_eq!(state.hwnd_list(HwndListFilter { window: Some(message), children: true, thread: 0 }), vec![second, first]);
    assert_eq!(state.hwnd_list(HwndListFilter { window: Some(message), children: false, thread: 0 }), vec![message]);
    assert!(!state.is_child(message, first));
}

#[test]
fn set_parent_moves_a_window_between_the_two_roots() {
    let (mut state, desktop, message, top, first, _) = scene();
    // To the desktop: a top-level window again, leaving the message root.
    assert_eq!(state.set_parent(7, first, None), Ok(Some(message)));
    assert!(!state.get(first).unwrap().message_only);
    assert_eq!(state.ancestor(first, GA_PARENT), Some(desktop));
    // Under the message root by naming it.
    assert_eq!(state.set_parent(7, first, Some(message)), Ok(Some(desktop)));
    assert!(state.get(first).unwrap().message_only);
    assert_eq!(state.ancestor(first, GA_PARENT), Some(message));
    // Naming the desktop window is naming no parent.
    assert_eq!(state.set_parent(7, top, Some(message)), Ok(Some(desktop)));
    assert_eq!(state.set_parent(7, top, Some(desktop)), Ok(Some(message)));
    assert_eq!(state.get(top).unwrap().parent, None);
    assert!(!state.get(top).unwrap().message_only);
    // A root moves nowhere.
    assert_eq!(state.set_parent(THREADLESS, message, None), Err(WindowError::InvalidParameter));
    assert_eq!(state.set_parent(THREADLESS, desktop, Some(top)), Err(WindowError::InvalidParameter));
}

#[test]
fn a_root_as_owner_is_no_owner() {
    let (mut state, _, message, top, ..) = scene();
    state.windows.iter_mut().find(|(id, _)| *id == top).unwrap().1.style = crate::win32_window::styles::WS_POPUP;
    assert_eq!(state.set_popup_owner(top, Some(message)), Ok(()));
    assert_eq!(state.get(top).unwrap().owner, None);
}

#[test]
fn a_parentless_message_class_creation_adopts_the_threadless_root_once() {
    let mut state = WindowManager::new_in_block(owner_block(0));
    let name: Vec<u16> = "Message".encode_utf16().collect();
    let atom = state.register_class(&name, 0x40).unwrap();
    let root = state.create_message_root(atom, DPI_CONTEXT_FIXTURE).unwrap();
    let adopted = state.create_class_atom(7, None, atom).unwrap();
    assert_eq!(adopted, root);
    assert_eq!(state.get(root).unwrap().owner_tid, 7);
    assert!(state.queue_process(7).is_some());
    // Once owned, a second one is an ordinary top-level window.
    let other = state.create_class_atom(8, None, atom).unwrap();
    assert_ne!(other, root);
    assert!(!state.get(other).unwrap().is_root());
    // A message-class child is never the root.
    let child = state.create_class_atom(8, Some(other), atom).unwrap();
    assert_ne!(child, root);
    // The adopting thread's exit leaves the root thread-less again.
    let _ = state.exit_thread(7);
    let record = state.get(root).unwrap();
    assert_eq!((record.owner_tid, record.wndproc), (THREADLESS, 0));
}
