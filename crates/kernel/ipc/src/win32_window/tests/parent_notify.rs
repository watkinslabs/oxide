use super::*;
/// A per-monitor-aware context value, as the desktop window is created with.
const DPI_CONTEXT_FIXTURE: u32 = 0x22;
use crate::win32_window::styles::{WS_CHILD, WS_POPUP, WS_EX_NOPARENTNOTIFY};

fn child_of(manager: &mut WindowManager, parent: WindowId, id: u64) -> WindowId {
    let window = manager.create(7, Some(parent), 0x2000).unwrap();
    manager.set_window_styles(window, WS_CHILD, 0).unwrap();
    manager.set_control_id(window, id).unwrap();
    window
}

#[test]
fn parent_notify_child_sends_event_and_id_to_parent() {
    let mut manager = WindowManager::new();
    let top = manager.create(7, None, 0x1000).unwrap();
    let edit = child_of(&mut manager, top, 15);
    let lparam = u64::from(edit.raw());
    assert_eq!(manager.parent_notify(edit, Lifetime::Create), Some(ParentNotify { parent: top, wparam: 0x000f_0001, lparam }));
    assert_eq!(manager.parent_notify(edit, Lifetime::Destroy), Some(ParentNotify { parent: top, wparam: 0x000f_0002, lparam }));
}

#[test]
fn parent_notify_id_is_low_word_zero_extended() {
    let mut manager = WindowManager::new();
    let top = manager.create(7, None, 0x1000).unwrap();
    let edit = child_of(&mut manager, top, 0xffff_ffff_8001_fffe);
    let wparam = manager.parent_notify(edit, Lifetime::Destroy).unwrap().wparam;
    assert_eq!(wparam, 0xfffe_0002);
}

#[test]
fn parent_notify_immediate_parent_only() {
    let mut manager = WindowManager::new();
    let top = manager.create(7, None, 0x1000).unwrap();
    let mid = child_of(&mut manager, top, 1);
    let leaf = child_of(&mut manager, mid, 2);
    assert!(manager.parent_notify(leaf, Lifetime::Create).is_some_and(|notify| notify.parent == mid));
}

#[test]
fn parent_notify_declined_or_popup_child_tells_nobody() {
    let mut manager = WindowManager::new();
    let top = manager.create(7, None, 0x1000).unwrap();
    let quiet = child_of(&mut manager, top, 3);
    manager.set_window_styles(quiet, WS_CHILD, WS_EX_NOPARENTNOTIFY).unwrap();
    let popup = manager.create(7, Some(top), 0x2000).unwrap();
    manager.set_window_styles(popup, WS_CHILD | WS_POPUP, 0).unwrap();
    for event in [Lifetime::Create, Lifetime::Destroy] {
        assert_eq!(manager.parent_notify(quiet, event), None);
        assert_eq!(manager.parent_notify(popup, event), None);
    }
}

#[test]
fn parent_notify_reads_styles_when_due() {
    let mut manager = WindowManager::new();
    let top = manager.create(7, None, 0x1000).unwrap();
    let edit = child_of(&mut manager, top, 4);
    assert!(manager.parent_notify(edit, Lifetime::Destroy).is_some());
    manager.set_window_styles(edit, WS_CHILD, WS_EX_NOPARENTNOTIFY).unwrap();
    assert_eq!(manager.parent_notify(edit, Lifetime::Destroy), None);
}

#[test]
fn parent_notify_top_level_tells_nobody() {
    let mut manager = WindowManager::new();
    let top = manager.create(7, None, 0x1000).unwrap();
    manager.set_window_styles(top, WS_CHILD, 0).unwrap();
    for event in [Lifetime::Create, Lifetime::Destroy] { assert_eq!(manager.parent_notify(top, event), None); }
}

#[test]
fn parent_notify_gone_window_tells_nobody() {
    let mut manager = WindowManager::new();
    let top = manager.create(7, None, 0x1000).unwrap();
    let edit = child_of(&mut manager, top, 5);
    manager.destroy(edit).unwrap();
    assert_eq!(manager.parent_notify(edit, Lifetime::Destroy), None);
}

/// The desktop window has no owning thread until a desktop process adopts
/// it, so a post to it — the WM_PARENTNOTIFY desktop notifications — fails
/// like the reference's thread-less desktop: refused, nothing queued.
#[test]
fn desktop_window_post_is_refused_and_queues_nothing() {
    use crate::win32_window::{handle_space::owner_block, MessageFilter, QueueResult, WinMessage, WindowError, WindowRect};
    let mut manager = WindowManager::new_in_block(owner_block(0));
    let desktop = manager.create_desktop_root(WindowRect { left: 0, top: 0, right: 640, bottom: 480 }, DPI_CONTEXT_FIXTURE).unwrap();
    let top = manager.create(7, None, 0x1000).unwrap();
    let message = WinMessage { hwnd: Some(desktop), message: 0x0210, wparam: 1, lparam: i64::from(top.raw()) };
    assert_eq!(manager.post_to_window(desktop, message), Err(WindowError::NoSuchWindow));
    assert!(matches!(manager.take_posted_for_thread(7, MessageFilter { hwnd: None, first: 0, last: 0 }), QueueResult::Empty));
}
