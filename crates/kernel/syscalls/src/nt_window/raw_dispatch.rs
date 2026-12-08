//! Raw input is desktop-wide: one hardware transition reaches every process
//! registered for it (`ipc::win32_window::rawinput::dispatch_mouse`).
use alloc::sync::Arc;
use alloc::vec::Vec;
use ipc::win32_window::rawinput::{dispatch_mouse, RawMouse};
use super::GuiEntry;

/// Queue `mouse` on every admitting process; `holder` is the entry whose
/// window took the input. Each record wakes the registered thread whose queue
/// takes it. # C: O(N_processes * (N_windows + N_queues)) # Lk: GUI held
pub(super) fn mouse(entries: &mut [GuiEntry], holder: usize, mouse: RawMouse) {
    let flags: Vec<bool> = entries.iter().map(|entry| entry.foreground).collect();
    let _ = dispatch_mouse(&flags, holder, |index, foreground| entries[index].windows.lock().deliver_raw_mouse(mouse, foreground));
}

/// Inject one pointer transition into the calling process and hand the raw
/// record it makes to the desktop. # C: O(N_processes * (N_windows + N_queues))
pub(super) fn inject_mouse_for_current(ev_type: u16, code: u16, value: i32) -> bool {
    let Some(cur) = sched::live::current().filter(|task| task.is_nt_personality()) else { return false; };
    let group = Arc::clone(&cur.thread_group);
    let mut entries = super::GUI.lock();
    let index = super::owner::entry_index(&mut entries, &group);
    let result = entries[index].windows.lock().post_hardware_mouse(ev_type, code, value);
    if let Ok(Some(raw)) = result { mouse(&mut entries, index, raw); }
    result.is_ok()
}
