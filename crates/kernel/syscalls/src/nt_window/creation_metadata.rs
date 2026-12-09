//! Persist creation styles and top-level ownership before compositor publication.
use super::*;

/// Snapshot callback identity without retaining GUI locks across user dispatch.
/// # C: O(processes + windows); # Sleeps: no
pub(crate) fn window_call_context_current(hwnd: u64) -> Option<(ipc::win32_window::WindowRecord, bool)> {
    let current = sched::live::current().filter(|task| task.is_nt_personality())?;
    let window = valid_window(hwnd)?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group)))?;
    let record = entry.windows.lock().get(window)?;
    Some((record, record.owner_tid == current.tid as u64))
}

/// Record the creation styles, DPI awareness context, encoding, instance and owner. `ex_style` is the
/// creation's fitted one (`fix_ex_style`); the record takes the creation corrections
/// (`creation_record_styles`), so WS_VISIBLE stays out until the creation show sets it.
/// The one writer of a new window's styles. # C: O(processes + windows); # Sleeps: usercopy (thread DPI word)
pub(crate) fn set_creation_metadata_current(hwnd: u64, style: u32, ex_style: u32, owner: u64, instance: u64, ansi: bool) -> Result<(), ()> {
    let (style, ex_style) = ipc::win32_window::creation_record_styles(style, ex_style);
    let dpi_context = super::creation_dpi_context_for_current();
    let current = sched::live::current().ok_or(())?;
    let window = valid_window(hwnd).ok_or(())?;
    let owner = if owner == 0 { None } else { Some(valid_window(owner).ok_or(())?) };
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group))).ok_or(())?;
    entry.windows.lock().set_window_styles(window, style, ex_style).map_err(|_| ())?;
    entry.windows.lock().set_creation_dpi_context(window, dpi_context).map_err(|_| ())?;
    entry.windows.lock().set_creation_encoding(window, ansi).map_err(|_| ())?;
    entry.windows.lock().set_window_long(window, ipc::win32_window::GWLP_HINSTANCE, 8, instance).map_err(|_| ())?;
    if owner.is_some() { entry.windows.lock().set_popup_owner(window, owner).map_err(|_| ())?; }
    Ok(())
}

/// Mark a window created under HWND_MESSAGE before its create callbacks run,
/// so it is never published to the display. # C: O(processes + windows)
pub(crate) fn set_message_only_current(hwnd: u64) -> Result<(), ()> {
    let current = sched::live::current().ok_or(())?;
    let window = valid_window(hwnd).ok_or(())?;
    let mut entries = GUI.lock();
    let entry = entries.iter_mut().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&current.thread_group))).ok_or(())?;
    let value = entry.windows.lock().set_message_only(window).map_err(|_| ());
    value
}
