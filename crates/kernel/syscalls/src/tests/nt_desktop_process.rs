use super::*;

/// The requester starts exactly the reference's desktop process.
#[test]
fn desktop_process_is_explorer_desktop_mode_in_the_system_directory() {
    assert_eq!(IMAGE_NAME, "\\??\\C:\\windows\\system32\\explorer.exe");
    assert_eq!(COMMAND_LINE, "\"C:\\windows\\system32\\explorer.exe\" /desktop");
    assert_eq!(SYSTEM_DIRECTORY, "C:\\windows\\system32\\");
    assert_eq!(INPUT_IDLE_TIMEOUT_MS, 10_000);
    assert_eq!(CLOSE_GRACE_NS, 1_000_000_000);
    let (vfs, dos) = crate::nt_process_create_attrs::image_paths(&IMAGE_NAME.encode_utf16().collect::<alloc::vec::Vec<_>>()).unwrap();
    assert!(vfs.ends_with("/windows/system32/explorer.exe"), "{vfs}");
    assert_eq!(dos, "C:\\windows\\system32\\explorer.exe");
}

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
