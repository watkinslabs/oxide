//! Window-station clipboard access. The store is the canonical owner of the
//! contents; this module is the client half: it resolves the caller,
//! validates windows against the real window tree, keeps the per-process
//! handle cache and delivers the notifications a transaction owes.
use super::super::*;
use ipc::win32_window::{CacheRelease, CachedFormat, ClientCache, ClipboardError, ClipboardNotify, GetReply, WinMessage, WindowId};
use ipc::win32_window::clipboard_client::{self, ClipboardHost, GetOutcome};
use crate::nt_user_callback::sync::{self as callback, Entry};

const WM_RENDERFORMAT: u32 = 0x0305;
const WM_RENDERALLFORMATS: u32 = 0x0306;
const WM_DESTROYCLIPBOARD: u32 = 0x0307;
const WM_DRAWCLIPBOARD: u32 = 0x0308;
const WM_CHANGECBCHAIN: u32 = 0x030d;
const WM_CLIPBOARDUPDATE: u32 = 0x031d;
/// EmptyClipboard waits this long for the previous owner's WM_DESTROYCLIPBOARD.
const DESTROY_CLIPBOARD_TIMEOUT_MS: u32 = 5000;

fn current_thread() -> Option<u64> {
    sched::live::current().filter(|task| task.is_nt_personality()).map(|task| task.tid as u64)
}

fn set_error(error: u32) { report_last_error(error); }

/// Resolve a caller-supplied HWND against the real window tree. Zero is the
/// absent window; anything else must name a live window. # C: O(N_processes + N_windows)
fn window(hwnd: u64) -> Result<Option<WindowId>, ClipboardError> {
    if hwnd == 0 { return Ok(None); }
    let id = valid_window(hwnd).ok_or(ClipboardError::InvalidWindow)?;
    if !access::window_exists(id) { return Err(ClipboardError::InvalidWindow); }
    Ok(Some(id))
}

fn post(id: WindowId, message: u32, wparam: u64, lparam: i64) {
    let _ = access::with_window_mut(id, |state| state.post_to_window(id, WinMessage {
        hwnd: Some(id), message, wparam, lparam }));
}

/// Deliver what a transaction owes: each content change posts
/// WM_CLIPBOARDUPDATE to every listener, and a named viewer is sent
/// WM_DRAWCLIPBOARD without waiting. # C: O(updates * N_listeners * N_windows)
fn deliver(notify: ClipboardNotify) {
    if notify.updates > 0 {
        let listeners = CLIPBOARD.lock().listeners().to_vec();
        for _ in 0..notify.updates { for listener in &listeners { post(*listener, WM_CLIPBOARDUPDATE, 0, 0); } }
    }
    if let Some(viewer) = notify.viewer {
        send::notify_any(viewer.raw() as u64, WM_DRAWCLIPBOARD, notify.owner.map_or(0, |owner| owner.raw() as u64), 0);
    }
}

/// Run `f` on the calling process's handle cache; a caller with no process
/// state gets an empty one. # C: O(processes)
fn with_cache<R>(f: impl FnOnce(&mut ClientCache) -> R) -> R {
    let Some(cur) = sched::live::current().filter(|task| task.is_nt_personality()) else { return f(&mut ClientCache::new()); };
    let mut entries = GUI.lock();
    let index = owner::entry_index(&mut entries, &cur.thread_group);
    f(&mut entries[index].clip_cache)
}

/// Release retired handles: GDI objects here, client allocations through the
/// client's own free callback. # C: O(handles) plus the callbacks; # Sleeps: yes
fn release(handles: Vec<CachedFormat>) {
    const NT_USER_FREE_CACHED_CLIPBOARD_DATA: u32 = crate::nt_user_callback::NT_USER_FREE_CACHED_CLIPBOARD_DATA;
    for entry in handles {
        if entry.handle == 0 { continue; }
        match ipc::win32_window::release_kind(entry.format) {
            CacheRelease::GdiObject => { let _ = crate::nt_gdi::delete_object_for_current(entry.handle as u32); }
            CacheRelease::Client => {
                let mut payload = [0u8; 16];
                payload[..4].copy_from_slice(&entry.format.to_le_bytes());
                payload[8..].copy_from_slice(&entry.handle.to_le_bytes());
                let _ = callback::call(Entry::Dispatcher { id: NT_USER_FREE_CACHED_CLIPBOARD_DATA }, &payload);
            }
        }
    }
}

/// Whether a window belongs to the calling process. # C: O(processes + windows)
fn is_current_process_window(id: WindowId) -> bool {
    let Some(cur) = sched::live::current().filter(|task| task.is_nt_personality()) else { return false; };
    let entries = GUI.lock();
    let Some(entry) = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group))) else { return false; };
    let process = entry.windows.desktop().lock().get(id).map(|record| record.process);
    process == Some(entry.windows.process())
}

/// Admit one open request. Contents owned outside this process invalidate
/// the memory handles this process cached. # C: O(N_processes + N_windows) plus releases
pub fn open_clipboard_for_current(hwnd: u64) -> bool {
    let Some(thread) = current_thread() else { return false; };
    let result = window(hwnd).and_then(|window| CLIPBOARD.lock().open(thread, window));
    match result {
        Ok(owner) => {
            if !owner.is_some_and(is_current_process_window) { release(with_cache(ClientCache::invalidate_memory)); }
            true
        }
        Err(error) => { set_error(crate::nt_wine_window::clipboard_raw::last_error(error)); false }
    }
}

/// Close the transaction and notify when the contents changed.
/// # C: O(N_listeners * N_windows)
pub fn close_clipboard_for_current() -> bool {
    let Some(thread) = current_thread() else { return false; };
    let notify = { let mut clipboard = CLIPBOARD.lock(); clipboard.close(thread) };
    match notify {
        Ok(notify) => { deliver(notify); true }
        Err(error) => { set_error(crate::nt_wine_window::clipboard_raw::last_error(error)); false }
    }
}

/// Empty the clipboard: the previous owner hears WM_DESTROYCLIPBOARD first,
/// and every handle this process cached is released after.
/// # C: O(N_processes + N_windows) plus the send and releases; # Sleeps: yes
pub fn empty_clipboard_for_current() -> bool {
    let Some(thread) = current_thread() else { return false; };
    let owner = CLIPBOARD.lock().owner();
    if let Some(owner) = owner {
        let wait = send::policy::timeout_wait(send::policy::SMTO_ABORTIFHUNG, DESTROY_CLIPBOARD_TIMEOUT_MS, timekeeper::monotonic_ns());
        let _ = send::send_timeout_current(owner.raw() as u64, WM_DESTROYCLIPBOARD, 0, 0, false, wait);
    }
    let result = CLIPBOARD.lock().empty(thread);
    match result {
        Ok(()) => { release(with_cache(ClientCache::drain)); true }
        Err(error) => { set_error(crate::nt_wine_window::clipboard_raw::last_error(error)); false }
    }
}

/// Count of offered formats. # C: O(1)
pub fn clipboard_format_count() -> u64 { CLIPBOARD.lock().count() as u64 }

/// Whether one format is offered. # C: O(N_formats)
pub fn clipboard_format_available(format: u32) -> bool { CLIPBOARD.lock().is_available(format) }

/// Every offered format identifier. # C: O(N_formats)
pub fn clipboard_format_ids() -> Vec<u32> { CLIPBOARD.lock().format_ids() }

/// Highest-priority available format, zero for an empty clipboard and -1 when
/// none of the list is offered. # C: O(N_list * N_formats)
pub fn clipboard_priority_format(list: &[u32]) -> i32 { CLIPBOARD.lock().priority_format(list) }

/// Walk the offer order; success clears LastError, as the end of the walk is
/// told from a failure by it. # C: O(N_formats)
pub fn clipboard_enum_format(previous: u32) -> u32 {
    let Some(thread) = current_thread() else { return 0; };
    let result = CLIPBOARD.lock().enum_formats(thread, previous);
    match result {
        Ok(format) => { set_error(crate::nt_wine_window::clipboard_raw::ERROR_SUCCESS); format }
        Err(error) => { set_error(crate::nt_wine_window::clipboard_raw::last_error(error)); 0 }
    }
}

/// SetClipboardData. A cache-only call records the handle the caller made
/// from bytes it unmarshaled; otherwise the bytes enter the store and the
/// caller's own handle is cached for the stamped sequence number, releasing
/// the handle it replaces. # C: O(N_formats + N_bytes) plus the release
pub fn clipboard_set_data(format: u32, handle: u64, data: Option<&[u8]>, cache_only: Option<u32>) -> Result<(), ClipboardError> {
    if let Some(seqno) = cache_only {
        return if with_cache(|cache| cache.record_handle(format, seqno, handle)) { Ok(()) } else { Err(ClipboardError::InvalidParameter) };
    }
    let lcid = sched::live::current().map_or(0, |task| {
        let group = &task.thread_group;
        crate::nt_locale::Locales::from_stored(group.nt_system_lcid.load(core::sync::atomic::Ordering::Relaxed),
            group.nt_user_lcid.load(core::sync::atomic::Ordering::Relaxed),
            group.nt_user_ui_language.load(core::sync::atomic::Ordering::Relaxed) as u16).locale(crate::nt_locale::Which::User)
    });
    let seqno = CLIPBOARD.lock().set_data(format, data, lcid)?;
    let entry = (data.is_some() && handle != 0).then_some(CachedFormat { format, seqno, handle });
    let previous = with_cache(|cache| cache.replace(format, entry));
    release(previous.into_iter().collect());
    Ok(())
}

/// The client read loop over the store, this process's cache and the render
/// callbacks.
struct Host { thread: u64 }

impl ClipboardHost for Host {
    fn get(&mut self, format: u32, render: bool, cached: Option<u32>, capacity: u64, out: &mut Vec<u8>) -> (Result<(), ClipboardError>, GetReply) {
        CLIPBOARD.lock().get_request(self.thread, format, render, cached, capacity, out)
    }
    fn cache<R>(&mut self, f: impl FnOnce(&mut ClientCache) -> R) -> R { with_cache(f) }
    fn render_synthesized(&mut self, format: u32, from: u32) {
        let mut payload = [0u8; 8];
        payload[..4].copy_from_slice(&format.to_le_bytes());
        payload[4..].copy_from_slice(&from.to_le_bytes());
        let _ = callback::call(Entry::Dispatcher { id: crate::nt_user_callback::NT_USER_RENDER_SYNTHESIZED_FORMAT }, &payload);
    }
    fn render_format(&mut self, owner: WindowId, format: u32) {
        let _ = send::send_message_current(owner.raw() as u64, WM_RENDERFORMAT, format as u64, 0, false);
    }
}

/// GetClipboardData's read: the outcome and the stored size. `out` holds the
/// bytes a data-only or unmarshal answer hands back. # C: O(render rounds * N_bytes) plus renders; # Sleeps: yes
pub fn clipboard_read(format: u32, data_only: bool, capacity: u64, out: &mut Vec<u8>) -> (GetOutcome, u64) {
    let Some(thread) = current_thread() else { return (GetOutcome::Failed(ClipboardError::NotOpen), 0); };
    clipboard_client::read(&mut Host { thread }, format, data_only, capacity, out)
}

/// Window that owns the current contents. # C: O(1)
pub fn clipboard_owner() -> u64 { CLIPBOARD.lock().owner().map_or(0, |id| id.raw() as u64) }
/// Window that holds the clipboard open. # C: O(1)
pub fn clipboard_open_window() -> u64 { CLIPBOARD.lock().open_window().map_or(0, |id| id.raw() as u64) }
/// First viewer in the chain. # C: O(1)
pub fn clipboard_viewer() -> u64 { CLIPBOARD.lock().viewer().map_or(0, |id| id.raw() as u64) }
/// Change sequence number. # C: O(1)
pub fn clipboard_sequence() -> u64 { CLIPBOARD.lock().sequence() as u64 }

/// Install a viewer and hand it its first redraw. # C: O(N_processes + N_windows)
pub fn clipboard_set_viewer(hwnd: u64) -> u64 {
    let result = window(hwnd).and_then(|viewer| CLIPBOARD.lock().set_viewer(viewer, None));
    let previous = match result {
        Ok((previous, owner)) => {
            if hwnd != 0 { send::notify_any(hwnd, WM_DRAWCLIPBOARD, owner.map_or(0, |owner| owner.raw() as u64), 0); }
            previous.map_or(0, |id| id.raw() as u64)
        }
        Err(error) => { set_error(crate::nt_wine_window::clipboard_raw::last_error(error)); 0 }
    };
    previous
}

/// Remove one window from the viewer chain. A caller whose belief about the
/// current viewer is stale has the chain walked by message instead, and
/// answers what that viewer's procedure answers.
/// # C: O(N_processes + N_windows) plus the send; # Sleeps: yes
pub fn clipboard_change_chain(hwnd: u64, next: u64) -> bool {
    if hwnd == 0 { return false; }
    let result = window(next).and_then(|next_id| window(hwnd).map(|removed| (removed, next_id)))
        .and_then(|(removed, next_id)| CLIPBOARD.lock().set_viewer(next_id, removed));
    match result {
        Ok(_) => true,
        Err(ClipboardError::Pending) => {
            let viewer = CLIPBOARD.lock().viewer();
            viewer.map_or(true, |viewer| send::send_message_current(viewer.raw() as u64, WM_CHANGECBCHAIN, hwnd, next, false).map_or(true, |answer| answer == 0))
        }
        Err(error) => { set_error(crate::nt_wine_window::clipboard_raw::last_error(error)); false }
    }
}

/// Register or remove one format listener. # C: O(N_listeners + N_windows)
pub fn clipboard_listener(hwnd: u64, add: bool) -> bool {
    let result = window(hwnd).and_then(|id| id.ok_or(ClipboardError::InvalidWindow)).and_then(|id| {
        let mut clipboard = CLIPBOARD.lock();
        if add { clipboard.add_listener(id) } else { clipboard.remove_listener(id) }
    });
    match result {
        Ok(()) => true,
        Err(error) => { set_error(crate::nt_wine_window::clipboard_raw::last_error(error)); false }
    }
}

/// A window about to hear WM_DESTROY that owns the contents first renders
/// every delayed format, then releases ownership. # C: O(N_formats²) plus the send; # Sleeps: yes
pub fn clipboard_release_owner(id: WindowId) {
    if CLIPBOARD.lock().owner() != Some(id) { return; }
    let _ = send::send_message_current(id.raw() as u64, WM_RENDERALLFORMATS, 0, 0, false);
    let notify = { let mut clipboard = CLIPBOARD.lock(); clipboard.release_owner(id) };
    if let Ok(notify) = notify { deliver(notify); }
}

/// Retire every clipboard reference to a destroyed window. # C: O(N_formats² + N_listeners)
pub fn clipboard_forget_window(id: WindowId) {
    let notify = { let mut clipboard = CLIPBOARD.lock(); clipboard.cleanup_window(id) };
    deliver(notify);
}

/// Close the transaction an exiting thread left open. # C: O(N_formats + N_listeners)
pub fn clipboard_forget_thread(tid: u64) {
    let notify = { let mut clipboard = CLIPBOARD.lock(); clipboard.cleanup_thread(tid) };
    deliver(notify);
}
