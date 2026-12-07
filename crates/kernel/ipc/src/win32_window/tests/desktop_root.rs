//! The desktop window record: created thread-less with its window state,
//! adopted by a parentless desktop-class creation, detached at thread exit.
use super::*;
/// A per-monitor-aware context value, as the desktop window is created with.
const DPI_CONTEXT_FIXTURE: u32 = 0x22;
use crate::win32_window::handle_space::owner_block;

const SCREEN: WindowRect = WindowRect { left: 0, top: 0, right: 1024, bottom: 768 };

fn units(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

#[test]
fn the_desktop_window_is_a_threadless_desktop_class_record_covering_the_display() {
    let mut state = WindowManager::new_in_block(owner_block(0));
    let root = state.create_desktop_root(SCREEN, DPI_CONTEXT_FIXTURE).unwrap();
    let record = state.get(root).unwrap();
    assert_eq!((record.owner_tid, record.parent, record.class_atom), (THREADLESS, None, Some(DESKTOP_CLASS_ATOM)));
    assert_eq!(record.style, DESKTOP_ROOT_STYLE);
    assert!(record.desktop_root && record.is_visible());
    assert_eq!(record.client_rect, Some(SCREEN));
    assert_eq!(state.rect(root), Some(SCREEN));
    assert_eq!(state.desktop_root(), Some(root));
    // No thread, no queue: nothing can be posted to it.
    assert!(state.queue_process(THREADLESS).is_none());
    // One desktop, one desktop window.
    assert_eq!(state.create_desktop_root(SCREEN, DPI_CONTEXT_FIXTURE), Err(WindowError::InvalidParent));
}

#[test]
fn a_parentless_desktop_class_creation_adopts_the_threadless_record() {
    let mut state = WindowManager::new_in_block(owner_block(0));
    let root = state.create_desktop_root(SCREEN, DPI_CONTEXT_FIXTURE).unwrap();
    state.register_class(&units("#32769"), 0x30).unwrap();
    let adopted = state.create_class_atom(7, None, DESKTOP_CLASS_ATOM).unwrap();
    assert_eq!(adopted, root);
    assert!(state.queue_process(7).is_some());
    // Once owned, a second desktop-class creation is an ordinary window.
    let other = state.create_class_atom(8, None, DESKTOP_CLASS_ATOM).unwrap();
    assert_ne!(other, root);
    assert!(!state.get(other).unwrap().desktop_root);
    // The adopter runs the class procedure, as any window of the class does.
    let record = state.get(root).unwrap();
    assert_eq!((record.owner_tid, record.wndproc), (7, state.get(other).unwrap().wndproc));
    assert_ne!(record.wndproc, 0);
}

#[test]
fn the_desktop_window_outlives_its_adopting_thread() {
    let mut state = WindowManager::new_in_block(owner_block(0));
    let root = state.create_desktop_root(SCREEN, DPI_CONTEXT_FIXTURE).unwrap();
    state.register_class(&units("#32769"), 0x30).unwrap();
    assert_eq!(state.create_class_atom(7, None, DESKTOP_CLASS_ATOM), Ok(root));
    let top = state.create(7, None, 0x40).unwrap();
    let removed = state.exit_thread(7);
    assert_eq!(removed, [top]);
    assert_eq!(state.get(root).map(|record| (record.owner_tid, record.wndproc)), Some((THREADLESS, 0)));
    // Thread-less again: the next desktop-class creation adopts it.
    assert_eq!(state.create_class_atom(9, None, DESKTOP_CLASS_ATOM), Ok(root));
}

#[test]
fn a_desktop_class_child_is_never_the_desktop_window() {
    let mut state = WindowManager::new_in_block(owner_block(0));
    let root = state.create_desktop_root(SCREEN, DPI_CONTEXT_FIXTURE).unwrap();
    state.register_class(&units("#32769"), 0x30).unwrap();
    let top = state.create(7, None, 0x40).unwrap();
    let child = state.create_class_atom(7, Some(top), DESKTOP_CLASS_ATOM).unwrap();
    assert_ne!(child, root);
    assert_eq!(state.get(root).unwrap().owner_tid, THREADLESS);
}

/// The desktop process adopts the record and positions it over the virtual
/// screen: the record keeps the awareness it was created with (never zero),
/// and its rectangle follows the move.
#[test]
fn an_adopted_desktop_window_keeps_its_awareness_through_a_move() {
    let mut state = WindowManager::new_in_block(owner_block(0));
    let root = state.create_desktop_root(WindowRect { left: 0, top: 0, right: 0, bottom: 0 }, DPI_CONTEXT_FIXTURE).unwrap();
    assert_eq!(state.window_dpi_context(root), Some(DPI_CONTEXT_FIXTURE));
    state.register_class(&units("#32769"), 0x30).unwrap();
    assert_eq!(state.create_class_atom(7, None, DESKTOP_CLASS_ATOM), Ok(root));
    state.set_rect(root, SCREEN).unwrap();
    assert_eq!(state.rect(root), Some(SCREEN));
    assert_eq!(state.window_dpi_context(root), Some(DPI_CONTEXT_FIXTURE));
}
