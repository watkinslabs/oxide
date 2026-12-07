//! The desktop process's window (`31fl§6`): integral class atoms, the
//! adopted desktop record, owner-block routing and the desktop notifications.
use super::*;
/// A per-monitor-aware context value, as the desktop window is created with.
const DPI_CONTEXT_FIXTURE: u32 = 0x22;
use crate::win32_window::{handle_space::owner_block, integral_atom, Lifetime, MIN_STRING_ATOM};
use crate::win32_window::styles::{WS_CHILD, WS_POPUP, WS_EX_NOPARENTNOTIFY};

fn units(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

/// The desktop class is created by atom (`MAKEINTATOM(32769)`); an integral
/// name registers under its own value, every other name above it.
#[test]
fn integral_class_names_are_their_own_atom() {
    assert_eq!(integral_atom(&units("#32769")), Some(32769));
    assert_eq!(integral_atom(&units("#0")), None);
    assert_eq!(integral_atom(&units("#")), None);
    assert_eq!(integral_atom(&units("#49152")), None);
    assert_eq!(integral_atom(&units("#12a")), None);
    assert_eq!(integral_atom(&units("Edit")), None);
    let mut manager = WindowManager::new();
    let desktop = manager.register_class(&units("#32769"), 0x10).unwrap();
    let edit = manager.register_class(&units("Edit"), 0x20).unwrap();
    assert_eq!(desktop, crate::win32_window::DESKTOP_CLASS_ATOM);
    assert_eq!(edit, MIN_STRING_ATOM);
    assert!(manager.create_class_atom(7, None, 32769).is_ok());
    assert_eq!(manager.class_wndproc_by_atom(edit).is_some(), true);
}

#[test]
fn desktop_record_is_not_a_top_level_sibling_or_notifier() {
    let mut manager = WindowManager::new_in_block(owner_block(0));
    let desktop = manager.create_desktop_root(crate::win32_window::WindowRect { left: 0, top: 0, right: 640, bottom: 480 }, DPI_CONTEXT_FIXTURE).unwrap();
    let top = manager.create(7, None, 0x20).unwrap();
    assert!(manager.get(desktop).unwrap().desktop_root);
    assert_eq!(manager.position_siblings(None), alloc::vec![top]);
    assert_eq!(manager.desktop_notify(desktop, Lifetime::Create), None);
    assert_eq!(manager.create_desktop_root(crate::win32_window::WindowRect { left: 0, top: 0, right: 640, bottom: 480 }, DPI_CONTEXT_FIXTURE), Err(WindowError::InvalidParent));
}

/// Every window whose parent is the desktop posts it, popup and overlapped
/// alike, WS_EX_NOPARENTNOTIFY notwithstanding; children never do.
#[test]
fn top_level_windows_post_their_desktop_create_and_destroy() {
    let mut manager = WindowManager::new_in_block(owner_block(0));
    let top = manager.create(7, None, 0x10).unwrap();
    manager.set_window_styles(top, WS_POPUP, WS_EX_NOPARENTNOTIFY).unwrap();
    let raw = i64::from(top.raw());
    assert_eq!(manager.desktop_notify(top, Lifetime::Create), Some((0x0001, raw)));
    assert_eq!(manager.desktop_notify(top, Lifetime::Destroy), Some((0x0002, raw)));
    let child = manager.create(7, Some(top), 0x20).unwrap();
    manager.set_window_styles(child, WS_CHILD, 0).unwrap();
    assert_eq!(manager.desktop_notify(child, Lifetime::Create), None);
    let message = manager.create(7, None, 0x30).unwrap();
    manager.set_message_only(message).unwrap();
    assert_eq!(manager.desktop_notify(message, Lifetime::Destroy), None);
}
