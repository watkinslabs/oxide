//! Process-scoped adapters for canonical child identifiers.
use super::*;
use ipc::win32_window::LongPtrError;

/// The one SetWindowLong entry: style and parent-slot offsets go to their
/// owner transaction (`style_long`); every other field, a procedure and its
/// A/W encoding included, is replaced under the canonical GUI lock.
/// # C: O(N_process_gui_states + N_windows), plus procedure calls for a style
/// # Lk: GUI; # Ctx: task; # Sleeps: for a style or parent-slot offset
pub(crate) fn set_window_long_with_encoding_for_current(hwnd: u64, offset: i32, width: usize,
    value: u64, unicode: bool) -> Result<u64, LongPtrError> {
    // Another process's window is changed by its own thread: the change is
    // sent there, and the answer is what that thread's change answered.
    if window_call_context_current(hwnd).is_some_and(|(record, _)| !owned_by_current_process(&record)) {
        let wparam = super::internal_message::set_window_long_wparam(offset, width).ok_or(LongPtrError::InvalidIndex)?;
        return Ok(super::send::send_for_current(hwnd, super::internal_message::WM_WINE_SETWINDOWLONG, wparam, value));
    }
    if super::style_long::claims(offset) { return super::style_long::set_for_current(hwnd, offset, width, value); }
    let current = sched::live::current().filter(|task| task.is_nt_personality()).ok_or(LongPtrError::InvalidWindow)?;
    let window = valid_window(hwnd).ok_or(LongPtrError::InvalidWindow)?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group))).ok_or(LongPtrError::InvalidWindow)?;
    let value = entry.windows.lock().set_window_long_with_encoding(window, offset, width, value, unicode);
    value
}

/// Whether `record` is a window of the calling process. # C: O(processes)
fn owned_by_current_process(record: &ipc::win32_window::WindowRecord) -> bool {
    let Some(current) = sched::live::current().filter(|task| task.is_nt_personality()) else { return false; };
    GUI.lock().iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group)))
        .is_some_and(|entry| entry.windows.process() == record.process)
}

/// Query a WORD/DWORD/pointer field through its canonical owner, as a caller
/// of one flavour. # C: O(N_process_gui_states + N_windows)
pub(crate) fn get_window_long_for_current(hwnd: u64, offset: i32, width: usize, ansi: bool) -> Result<u64, LongPtrError> {
    let current = sched::live::current().filter(|task| task.is_nt_personality()).ok_or(LongPtrError::InvalidWindow)?;
    let window = valid_window(hwnd).ok_or(LongPtrError::InvalidWindow)?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group))).ok_or(LongPtrError::InvalidWindow)?;
    let value = entry.windows.lock().get_window_long_as(window, offset, width, ansi);
    value
}

/// Store a full-width child ID; do not resolve it through the HMENU owner.
/// # C: O(N_process_gui_states + N_windows)
/// # Lk: GUI; # Ctx: task; # Sleeps: no
pub(crate) fn set_control_id_for_current(hwnd: u64, value: u64) -> Result<u64, ()> {
    let current = sched::live::current().filter(|task| task.is_nt_personality()).ok_or(())?;
    let window = valid_window(hwnd).ok_or(())?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group))).ok_or(())?;
    let value = entry.windows.lock().set_control_id(window, value).map_err(|_| ());
    value
}
