//! One-window fact snapshots for the raw `NtUserCallHwnd` multiplexer.
use super::*;
use crate::nt_wine_window::hwnd_call::Snapshot;

/// None for a handle no window on the caller's desktop has. # C: O(processes + windows * depth)
/// The extra-area slot an MDI client's info occupies, one pointer in.
const MDI_CLIENT_INFO_OFFSET: i32 = 8;

pub(crate) fn hwnd_snapshot_for_current(hwnd: u64) -> Option<Snapshot> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let id = valid_window(hwnd)?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let state = &entry.windows.lock();
    let record = state.get(id)?;
    // The message-only top window is never visible, so nothing under it is.
    let mut ancestors_visible = !record.message_only;
    let mut parent = record.parent;
    let mut depth = 0;
    while let Some(up) = parent {
        let Some(above) = state.get(up) else { break; };
        if above.style & ipc::win32_window::WS_VISIBLE == 0 { ancestors_visible = false; break; }
        parent = above.parent;
        depth += 1;
        if depth > 64 { break; }
    }
    Some(Snapshot {
        hwnd: id.raw(),
        // A parentless child answers its root: a message-only one the
        // message-only top window.
        parent: record.parent.or_else(|| if record.message_only { state.message_root() } else { None }).map(|p| p.raw()).unwrap_or(0),
        owner: record.owner.map(|o| o.raw()).unwrap_or(0),
        style: record.style,
        unicode: record.unicode,
        ancestors_visible,
        current_thread: record.owner_tid == cur.tid as u64,
        current_process: record.process == entry.windows.process(),
        text_length: state.text(id).map(|t| t.len() as u32).unwrap_or(0),
        monitor_dpi: drm::primary_system_dpi(),
        dpi_context: record.dpi_context,
        dlg_info: record.dlg_info,
        // The client info lives at the pointer slot of the extra area, and
        // only a window marked an MDI client reports it.
        mdi_client_info: if record.mdi_client { state.get_window_long(id, MDI_CLIENT_INFO_OFFSET, 8).unwrap_or(0) } else { 0 },
    })
}
