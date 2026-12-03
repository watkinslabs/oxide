use super::*;
use crate::nt_window::internal_message::{classify, Internal, WM_WINE_DISPLAY_FOCUS};
const CHILD_TID: u64 = 23;
const ROOT_TID: u64 = 17;
const WS_CHILD: u32 = 0x4000_0000;

fn setup() -> (WindowManager, WindowId, WindowId) {
    let mut state = WindowManager::new();
    let root = state.create(ROOT_TID, None, 0).unwrap();
    let child = state.create(CHILD_TID, Some(root), 0).unwrap();
    state.set_window_styles(child, WS_CHILD, 0).unwrap();
    state.set_focus(CHILD_TID, Some(child)).unwrap();
    (state, root, child)
}
fn focus(state: &mut WindowManager, sent: &mut crate::nt_window::send::Queue, id: WindowId, active: bool) -> bool {
    let record = Record::new(Opcode::Focus, 1, id.raw() as u64, (active as u32).to_le_bytes().to_vec()).unwrap();
    apply_event(state, &mut SysKeyLatch::default(), sent, &record, None, |_, _, _, _, _, _, _| false)
}

#[test]
fn the_display_focus_is_queued_for_the_windows_thread_and_edits_nothing_here() {
    let (mut state, root, child) = setup();
    let mut sent = crate::nt_window::send::Queue::new();
    assert!(focus(&mut state, &mut sent, root, true));
    assert!(focus(&mut state, &mut sent, root, false));
    assert_eq!(state.active_window(), None, "activation runs on the window's thread, not the display's");
    assert_eq!(state.focused(), Some(child));
    assert!(state.peek_for_thread(ROOT_TID, gui::MessageFilter { hwnd: None, first: 0, last: 0 }, false).is_none(), "nothing is posted");
    let queued = sent.queued(ROOT_TID);
    let hwnd = root.raw() as u64;
    assert_eq!(queued, alloc::vec![(hwnd, WM_WINE_DISPLAY_FOCUS, 1, 0), (hwnd, WM_WINE_DISPLAY_FOCUS, 0, 0)]);
    assert_eq!(classify(queued[0].1, queued[0].2, queued[0].3), Internal::DisplayFocus { focused: true });
    assert!(sent.queued(CHILD_TID).is_empty());
}

#[test]
fn a_child_or_unknown_window_takes_no_display_focus() {
    let (mut state, root, child) = setup();
    let mut sent = crate::nt_window::send::Queue::new();
    assert!(!focus(&mut state, &mut sent, child, true));
    state.destroy(root).unwrap();
    assert!(!focus(&mut state, &mut sent, root, true));
    assert!(sent.queued(ROOT_TID).is_empty() && sent.queued(CHILD_TID).is_empty());
}
