//! Cursor position, clip rectangle, show-count and cursor/icon objects for the
//! calling NT process.
use alloc::vec::Vec;
use ipc::win32_window::{CursorFrame, CursorIconDesc, CursorPos, FrameInfo, IconInfo, WindowRect};
use super::super::owner::{with_state, with_state_mut};
use super::super::valid_window;

/// Virtual screen rectangle the cursor is bounded by. An absent compositor
/// leaves an empty desktop, which clamps every position to its origin.
/// # C: O(N_monitors)
pub(crate) fn virtual_screen() -> WindowRect {
    crate::nt_wine_window::metrics::virtual_screen_rect(crate::nt_compositor::monitors_current)
        .unwrap_or(WindowRect { left: 0, top: 0, right: 0, bottom: 0 })
}

/// Tick count the cursor owner stamps position changes with. # C: O(1)
fn now_ms() -> u32 { timekeeper::monotonic_ns().saturating_div(1_000_000) as u32 }

/// # C: O(N_nt_processes)
pub(crate) fn cursor_pos_for_current() -> Option<(i32, i32)> { with_state(|state| state.cursor_pos()) }

/// # C: O(N_nt_processes)
pub(crate) fn set_cursor_pos_for_current(x: i32, y: i32) -> bool {
    let screen = virtual_screen();
    with_state_mut(|state| { state.set_cursor_pos(x, y, screen, now_ms()); true }).unwrap_or(false)
}

/// # C: O(N_nt_processes)
pub(crate) fn clip_cursor_for_current(rect: Option<WindowRect>) -> bool {
    let screen = virtual_screen();
    with_state_mut(|state| state.clip_cursor(rect, screen, now_ms())).unwrap_or(false)
}

/// What the display must do about the calling process's clip: the window
/// whose surface the pointer is held by (the active one, else the focused
/// one) and the rectangle, absent to release the pointer. # C: O(N_nt_processes)
pub(crate) fn clip_confinement_for_current() -> Option<(u64, Option<WindowRect>)> {
    let screen = virtual_screen();
    with_state(|state| {
        let window = state.active_window().or(state.focused())?;
        Some((window.raw() as u64, state.confinement(screen)))
    })?
}

/// Release the calling process's clip, as a change of foreground does.
/// Answers whether one was confining the pointer. # C: O(N_nt_processes)
pub(crate) fn release_clip_for_current() -> bool {
    let screen = virtual_screen();
    with_state_mut(|state| {
        let confining = state.confinement(screen).is_some();
        state.clip_cursor(None, screen, now_ms());
        confining
    }).unwrap_or(false)
}

/// # C: O(N_nt_processes)
pub(crate) fn clip_cursor_rect_for_current() -> Option<WindowRect> {
    let screen = virtual_screen();
    with_state(|state| state.clip_cursor_rect(screen))
}

/// # C: O(N_nt_processes)
pub(crate) fn show_cursor_for_current(show: bool) -> Option<i32> { with_state_mut(|state| state.show_cursor(show)) }

/// # C: O(N_nt_processes)
pub(crate) fn desktop_cursor_for_current() -> Option<(u64, bool, (i32, i32))> {
    let task = sched::live::current().filter(|task| task.is_nt_personality())?;
    let mut entries = super::super::GUI.lock();
    let index = super::super::owner::entry_index(&mut entries, &task.thread_group);
    let view = &entries[index].windows;
    let foreground = entries.iter().find(|entry| entry.foreground && entry.windows.same_desktop(view));
    let state = foreground.map_or(view, |entry| &entry.windows).lock();
    let (cursor, showing) = foreground.map_or((0, true), |_| state.foreground_cursor());
    Some((cursor, showing, state.cursor_pos()))
}

/// # C: O(N_nt_processes)
pub(crate) fn cursor_history_for_current() -> Option<Vec<CursorPos>> {
    with_state(|state| state.cursor_history().to_vec())
}

/// # C: O(N_nt_processes + N_cursor_objects)
pub(crate) fn create_cursor_icon_for_current(is_icon: bool) -> u64 {
    with_state_mut(|state| state.create_cursor_icon(is_icon).unwrap_or(0)).unwrap_or(0)
}

/// # C: O(N_nt_processes + N_cursor_objects * N_steps)
pub(crate) fn set_cursor_icon_data_for_current(handle: u64, module: &[u16], res_name: Option<&[u16]>,
    res_id: Option<u16>, desc: &CursorIconDesc<'_>) -> bool {
    with_state_mut(|state| state.set_cursor_icon_data(handle, module, res_name, res_id, desc).is_ok()).unwrap_or(false)
}

/// # C: O(N_nt_processes + N_cursor_objects)
pub(crate) fn find_existing_cursor_icon_for_current(module: &[u16], rsrc: u64) -> u64 {
    with_state(|state| state.find_existing_cursor_icon(module, rsrc).unwrap_or(0)).unwrap_or(0)
}

/// # C: O(N_nt_processes + N_cursor_objects)
pub(crate) fn icon_info_for_current(handle: u64) -> Option<IconInfo> { with_state(|state| state.icon_info(handle))? }

/// Module name, resource name and integer resource id of one object.
/// # C: O(N_nt_processes + N_cursor_objects)
pub(crate) fn icon_resource_for_current(handle: u64) -> Option<(Vec<u16>, Vec<u16>, Option<u16>)> {
    with_state(|state| state.icon_resource(handle).map(|(module, name, id)| (module.to_vec(), name.to_vec(), id)))?
}

/// # C: O(N_nt_processes + N_cursor_objects)
pub(crate) fn icon_size_for_current(handle: u64, step: u32) -> Option<(i32, i32)> {
    with_state(|state| state.icon_size(handle, step))?
}

/// # C: O(N_nt_processes + N_cursor_objects)
pub(crate) fn icon_frame_for_current(handle: u64, step: u32) -> Option<CursorFrame> {
    with_state(|state| state.icon_frame(handle, step))?
}

/// # C: O(N_nt_processes + N_cursor_objects)
pub(crate) fn cursor_frame_info_for_current(handle: u64, step: u32) -> Option<FrameInfo> {
    with_state(|state| state.cursor_frame_info(handle, step))?
}

/// # C: O(N_nt_processes + N_cursor_objects)
pub(crate) fn destroy_cursor_for_current(handle: u64) -> bool {
    with_state_mut(|state| state.destroy_cursor(handle)).unwrap_or(false)
}

/// # C: O(N_nt_processes + N_cursor_objects)
pub(crate) fn icon_param_for_current(handle: u64) -> u64 { with_state(|state| state.icon_param(handle)).unwrap_or(0) }

/// # C: O(N_nt_processes + N_cursor_objects)
#[allow(dead_code)] // KI-0673
/// Install the free-icon callback and its parameter together, answering the
/// parameter they replaced. The pair is one record: whoever replaces the
/// parameter replaces the callback that will free it. # C: O(N_nt_processes)
pub(crate) fn set_icon_free_params_for_current(handle: u64, callback: u64, param: u64) -> u64 {
    with_state_mut(|state| state.set_icon_free_params(handle, callback, param)).unwrap_or(0)
}


/// Icon a window presents: its own, falling back to its class icon. The small
/// class icon answers the small request. # C: O(N_nt_processes + N_windows)
pub(crate) fn window_icon_for_current(hwnd: u64, kind: u64) -> Option<u64> {
    let id = valid_window(hwnd)?;
    let offset = if kind == ipc::win32_window::ICON_BIG { ipc::win32_window::GCLP_HICON } else { ipc::win32_window::GCLP_HICONSM };
    with_state(|state| {
        state.get(id)?;
        let own = state.window_icon(id, kind);
        if own != 0 { return Some(own); }
        state.class_long(id, offset, 8).ok().filter(|value| *value != 0)
    })?
}

/// Install one window icon, answering the replaced one. The derived small
/// icon a large icon needs while no small icon is set is the large icon
/// scaled to the small-icon metrics; the one it replaces is destroyed first.
/// # C: O(N_nt_processes + N_windows) plus the copy callback; # Sleeps: yes
pub(crate) fn set_window_icon_for_current(hwnd: u64, kind: u64, icon: u64) -> Option<u64> {
    let id = valid_window(hwnd)?;
    let (previous, work) = with_state_mut(|state| state.set_window_icon(id, kind, icon))??;
    if work.release != 0 { let _ = destroy_cursor_for_current(work.release); }
    if work.derive != 0 {
        let derived = copy_small_icon(work.derive);
        if derived != 0 { let _ = with_state_mut(|state| state.set_derived_window_icon(id, derived)); }
    }
    Some(previous)
}

/// The small icon a class derives from its large one; zero derives nothing.
/// # C: O(1) plus the callback; # Sleeps: yes
pub(crate) fn derive_small_icon_for_current(icon: u64) -> u64 { if icon == 0 { 0 } else { copy_small_icon(icon) } }

/// The client's CopyImage of one icon at the small-icon size, or 0.
/// # C: O(1) plus the callback; # Sleeps: yes
fn copy_small_icon(icon: u64) -> u64 {
    use ipc::win32_window::def_proc::effects::{copy_image_params, IMAGE_ICON, SM_CXSMICON, SM_CYSMICON};
    use crate::nt_user_callback::sync::{self, Entry};
    let metric = |index: u32| crate::nt_wine_window::metrics::get(u64::from(index)) as i32;
    let params = copy_image_params(icon, IMAGE_ICON, (metric(SM_CXSMICON), metric(SM_CYSMICON)), 0);
    image_reply(sync::call(Entry::Dispatcher { id: crate::nt_user_callback::NT_USER_COPY_IMAGE }, &params))
}

/// The client's LoadImage of one integer-named resource, or 0.
/// # C: O(1) plus the callback; # Sleeps: yes
pub(crate) fn load_image_for_current(instance: u64, name: u64, kind: u32, size: (i32, i32), flags: u32) -> u64 {
    use ipc::win32_window::def_proc::effects::load_image_params;
    use crate::nt_user_callback::sync::{self, Entry};
    let params = load_image_params(instance, name, kind, size, flags);
    image_reply(sync::call(Entry::Dispatcher { id: crate::nt_user_callback::NT_USER_LOAD_IMAGE }, &params))
}

/// An image callback answers its handle as an eight-byte reply. # C: O(1)
fn image_reply(reply: Result<sched::nt_callback::chain::Reply, u64>) -> u64 {
    const HANDLE_BYTES: usize = 8;
    let Ok(reply) = reply else { return 0; };
    if reply.status != 0 || reply.ret_len as usize != HANDLE_BYTES { return 0; }
    crate::nt_user_callback::sync::read_reply(&reply, HANDLE_BYTES)
        .and_then(|bytes| bytes.try_into().ok()).map_or(0, u64::from_le_bytes)
}
