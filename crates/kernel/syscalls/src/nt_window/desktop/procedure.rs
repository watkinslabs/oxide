//! The desktop window procedure (`NtUserDesktopWindowProc`) under a
//! host-managed display; the answers are `nt_desktop_process`'s.
use crate::nt_desktop_process::{desktop_proc_answer, DesktopProcAnswer, WM_NCCREATE};

/// `CREATESTRUCTW.lpCreateParams`, the display GUID pointer.
const CREATE_PARAMS_OFF: u64 = 0;

/// Run the desktop procedure for one message on `hwnd`; `ansi` is the
/// caller's string kind. # C: O(N_windows)
/// # Ctx: NT syscall work fn, no GUI lock held
pub(crate) fn for_current(hwnd: u64, message: u32, wparam: u64, lparam: u64, ansi: bool) -> u64 {
    let create_params = message == WM_NCCREATE && lparam != 0
        && uaccess::get_user_u64(lparam.saturating_add(CREATE_PARAMS_OFF)).is_ok_and(|value| value != 0);
    let has_parent = create_params && super::super::valid_window(hwnd)
        .and_then(|window| super::super::access::with_state(|state| state.get(window).map(|record| record.parent.is_some())).flatten())
        .unwrap_or(false);
    match desktop_proc_answer(message, create_params, has_parent) {
        DesktopProcAnswer::Value(value) => value,
        DesktopProcAnswer::Default => super::super::def_window_proc_for_current(hwnd, message, wparam, lparam as i64, ansi),
    }
}
