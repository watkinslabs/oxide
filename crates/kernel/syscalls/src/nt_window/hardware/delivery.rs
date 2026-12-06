// Deliver a translated hardware view without extending the general dispatcher frame.
use super::super::{GUI, STATUS_SUCCESS, STATUS_INVALID_PARAMETER, copy_message};
use alloc::sync::Arc;
use ipc::win32_window::WinMessage;
use syscall::nt::NtWindowCall;

/// Usercopy runs outside GUI ownership; retirement names only the selected ID.
/// # C: O(N_process_gui_states + N_queued)
#[inline(never)]
pub(crate) fn deliver_for_current(operation: NtWindowCall, id: u64, view: WinMessage) -> Option<u64> {
    let (pointer, remove, get) = match operation {
        NtWindowCall::Peek { message, remove, .. } => (message, remove & ipc::win32_window::queue_status::PM_REMOVE != 0, false),
        NtWindowCall::Get { message, .. } => (message, true, true),
        _ => return Some(STATUS_INVALID_PARAMETER),
    };
    let current = sched::live::current()?;
    let stamp = {
        let mut entries = GUI.lock();
        let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group)))?;
        entry.windows.lock().note_queue_access(current.tid as u64, timekeeper::monotonic_ns());
        entry.windows.lock().read_selected_for_thread(current.tid as u64, id, get)?;
        let value = entry.windows.lock().message_stamp(current.tid as u64);
        value
    };
    if get { note_get(view); }
    if copy_message(pointer, view, stamp).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    if remove && !get {
        let mut entries = GUI.lock();
        if let Some(entry) = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group))) {
            let _ = entry.windows.lock().read_selected_for_thread(current.tid as u64, id, true);
        }
    }
    Some(STATUS_SUCCESS)
}

/// # C: O(1)
pub(crate) fn note_get(found: WinMessage) {
super::super::pump_profile::note_retrieval();
crate::wintrace::get_message(found.hwnd.map(|w| w.raw() as u64).unwrap_or(0), found.message as u64);
}
