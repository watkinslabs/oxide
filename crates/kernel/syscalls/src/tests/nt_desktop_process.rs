use super::*;

/// The desktop process alone keeps its desktop for one second.
#[test]
fn close_grace_is_one_second() { assert_eq!(CLOSE_GRACE_NS, 1_000_000_000); }

#[test]
fn desktop_procedure_refuses_a_parented_display_window_and_has_no_frame() {
    assert_eq!(desktop_proc_answer(WM_NCCREATE, true, true), DesktopProcAnswer::Value(0));
    assert_eq!(desktop_proc_answer(WM_NCCREATE, true, false), DesktopProcAnswer::Value(1));
    assert_eq!(desktop_proc_answer(WM_NCCREATE, false, true), DesktopProcAnswer::Value(1));
    assert_eq!(desktop_proc_answer(WM_NCCALCSIZE, false, false), DesktopProcAnswer::Value(0));
    // Host-managed display: application-range messages take the default
    // procedure like every other message.
    for message in [0x0010, 0x0210, 0x0400, 0x7fff] { assert_eq!(desktop_proc_answer(message, false, false), DesktopProcAnswer::Default); }
}
