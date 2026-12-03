//! The window manager's procedure owner: class and window procedures are
//! stored as handles and answered in the flavour the caller asks for.
use super::*;
use super::super::{ClassRegistration, GCLP_WNDPROC, GWLP_WNDPROC, LongPtrError};

const PROC_W: u64 = 0x0000_7ffd_0000_1000;
const PROC_A: u64 = 0x0000_7ffd_0000_2000;
const OTHER: u64 = 0x0000_7ffd_0000_3000;
const NAME: [u16; 3] = [b'A' as u16, b'p' as u16, b'p' as u16];

fn unicode_class() -> (WindowManager, super::super::WindowId) {
    let mut windows = WindowManager::new();
    let atom = windows.register_class_desc(ClassRegistration { atom: crate::win32_window::MIN_STRING_ATOM + 1, ..ClassRegistration::new(&NAME, PROC_W) }).unwrap();
    let window = windows.create_class_atom(1, None, atom).unwrap();
    (windows, window)
}

#[test]
fn registration_stores_the_procedure_handle_not_the_address() {
    let (windows, window) = unicode_class();
    let handle = windows.class_info(&NAME).unwrap().1;
    assert_eq!(windows.winproc_slot(handle), WinProcSlot::Index(NB_BUILTIN_PROCS));
    assert_eq!(windows.get(window).unwrap().wndproc, handle, "the window inherits the class handle");
    // Each flavour of caller is handed back what calls the procedure for it.
    assert_eq!(windows.class_long_as(window, GCLP_WNDPROC, 8, false), Ok(PROC_W));
    assert_eq!(windows.class_long_as(window, GCLP_WNDPROC, 8, true), Ok(handle), "no ANSI procedure: the handle");
    assert_eq!(windows.get_window_long_as(window, GWLP_WNDPROC, 8, false), Ok(PROC_W));
    assert_eq!(windows.get_window_long_as(window, GWLP_WNDPROC, 8, true), Ok(handle));
}

#[test]
fn setting_a_procedure_takes_the_callers_flavour_and_answers_the_old_one_in_it() {
    let (mut windows, window) = unicode_class();
    let class_handle = windows.get(window).unwrap().wndproc;
    // An ANSI subclass: the previous procedure comes back as the ANSI caller sees it.
    assert_eq!(windows.set_window_long_with_encoding(window, GWLP_WNDPROC, 8, PROC_A, false), Ok(class_handle));
    let record = windows.get(window).unwrap();
    assert!(!record.unicode);
    assert_eq!(windows.winproc_slot(record.wndproc), WinProcSlot::Index(NB_BUILTIN_PROCS + 1));
    assert_eq!(windows.get_window_long_as(window, GWLP_WNDPROC, 8, true), Ok(PROC_A));
    // Restoring through a Unicode caller hands that caller the ANSI handle.
    assert_eq!(windows.set_window_long_with_encoding(window, GWLP_WNDPROC, 8, PROC_W, true), Ok(record.wndproc));
    assert_eq!(windows.get(window).unwrap().wndproc, class_handle, "the same procedure reuses its handle");
    // A null procedure restores the class procedure.
    windows.set_window_long_with_encoding(window, GWLP_WNDPROC, 8, OTHER, true).unwrap();
    windows.set_window_long_with_encoding(window, GWLP_WNDPROC, 8, 0, true).unwrap();
    assert_eq!(windows.get(window).unwrap().wndproc, class_handle);
    assert_eq!(windows.set_window_long_with_encoding(window, GWLP_WNDPROC, 2, OTHER, true), Err(LongPtrError::InvalidIndex));
}

#[test]
fn a_class_procedure_change_takes_the_callers_flavour() {
    let (mut windows, window) = unicode_class();
    let old = windows.class_info(&NAME).unwrap().1;
    assert_eq!(windows.set_class_long_as(window, GCLP_WNDPROC, OTHER, 8, true), Ok(old), "no ANSI flavour: the handle");
    let stored = windows.class_info(&NAME).unwrap().1;
    assert_eq!(windows.winproc_slot(stored), WinProcSlot::Index(NB_BUILTIN_PROCS + 1));
    assert_eq!(windows.class_long_as(window, GCLP_WNDPROC, 8, true), Ok(OTHER));
    assert_eq!(windows.class_long_as(window, GCLP_WNDPROC, 8, false), Ok(stored));
}

#[test]
fn the_edit_control_handle_is_answered_unresolved_across_flavours() {
    let mut windows = WindowManager::new();
    let mut ansi = [0u64; NB_BUILTIN_PROCS];
    let mut unicode = [0u64; NB_BUILTIN_PROCS];
    ansi[WNDPROC_EDIT] = PROC_A; unicode[WNDPROC_EDIT] = PROC_W;
    windows.publish_builtin_winprocs(&ansi, &unicode);
    let edit = make_winproc(WNDPROC_EDIT);
    assert_eq!(windows.window_proc_for(edit, false, true), edit);
    assert_eq!(windows.window_proc_for(edit, false, false), PROC_W);
    assert_eq!(windows.window_proc_for(edit, true, true), PROC_A);
    // A builtin class procedure registered by address resolves to its slot,
    // and a window of it takes the creating call's flavour.
    let atom = windows.register_class_desc(ClassRegistration { builtin: true, atom: crate::win32_window::MIN_STRING_ATOM + 1, ..ClassRegistration::new(&NAME, PROC_W) }).unwrap();
    let window = windows.create_class_atom(1, None, atom).unwrap();
    assert_eq!(windows.get(window).unwrap().wndproc, edit);
    windows.set_creation_encoding(window, true).unwrap();
    assert!(!windows.get(window).unwrap().unicode);
}

#[test]
fn a_client_class_keeps_its_own_flavour_whatever_the_creating_call() {
    let (mut windows, window) = unicode_class();
    windows.set_creation_encoding(window, true).unwrap();
    assert!(windows.get(window).unwrap().unicode);
}
