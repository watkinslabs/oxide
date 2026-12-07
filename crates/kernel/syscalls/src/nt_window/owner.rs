//! Process GUI entry construction; every adapter uses the same initial state.
use super::*;
use core::sync::atomic::{AtomicU32, Ordering};
use ipc::win32_window::handle_space;

/// Blocks of the system-wide handle space already handed to a desktop's
/// window state. The window server's own block is never handed out.
static BLOCKS_TAKEN: AtomicU32 = AtomicU32::new(0);

/// Take the next block of the system-wide handle space. # C: O(1)
fn take_block() -> u32 { handle_space::owner_block(BLOCKS_TAKEN.fetch_add(1, Ordering::Relaxed)) }

/// The window state of `group`'s desktop, built by the desktop on first use:
/// every process attached to one desktop reaches the same tree. A process
/// attached to no desktop has nothing to share (KI-1761).
/// # C: O(1)
fn desktop_view(group: &Arc<sched::thread_group::ThreadGroup>) -> ipc::win32_window::WindowView {
    use ipc::win32_window::{DesktopWindows, WindowView};
    let desktop = group.nt_default_desktop.lock().object().and_then(|object| object.desktop());
    let members = Arc::downgrade(group);
    let Some(desktop) = desktop else { return WindowView::private(ipc::win32_window::WindowManager::new_in_block(take_block())).for_group(members); };
    let shared = desktop.windows_or_init(|| Arc::new(DesktopWindows::from_state(desktop_state(&desktop))));
    match shared.downcast::<DesktopWindows>() {
        Ok(windows) => WindowView::new(windows).for_group(members),
        Err(_) => WindowView::private(ipc::win32_window::WindowManager::new_in_block(take_block())).for_group(members),
    }
}

/// Class name of the message-only top window.
const MESSAGE_CLASS: &[u16] = &[b'M' as u16, b'e' as u16, b's' as u16, b's' as u16, b'a' as u16, b'g' as u16, b'e' as u16];

/// A desktop's window state as the desktop starts it: its thread-less
/// desktop window covering the display the desktop is shown on (empty while
/// no display is bound), published as the desktop's window (`31fl§6`), and
/// its thread-less message-only top window, published as the parent
/// HWND_MESSAGE names. The message root holds a reference on the `Message`
/// class name's user atom for the desktop's life, as the reference's does.
/// # C: O(monitors); # Lk: desktop windows slot, under GUI, then USER_ATOMS
#[inline(never)]
fn desktop_state(desktop: &sched::nt_object::NtDesktop) -> ipc::win32_window::WindowManager {
    let mut state = ipc::win32_window::WindowManager::new_in_block(take_block());
    let rect = crate::nt_wine_window::metrics::virtual_screen_rect(crate::nt_compositor::monitors_current)
        .unwrap_or(ipc::win32_window::WindowRect { left: 0, top: 0, right: 0, bottom: 0 });
    let dpi = crate::nt_wine_window::dpi_context::PER_MONITOR_AWARE;
    if let Ok(root) = state.create_desktop_root(rect, dpi) { let _ = desktop.publish_root(root.raw()); }
    let atom = USER_ATOMS.lock().add_class_atom(MESSAGE_CLASS);
    if let Some(root) = atom.and_then(|atom| state.create_message_root(atom, dpi).ok()) { let _ = desktop.publish_message_root(root.raw()); }
    state
}

/// Build `desktop`'s window state, and with it its desktop window, when it
/// has none yet. Never inlined: the state is built as a ~3 KiB temporary,
/// and inlined into `resolve_for_current` it stayed reserved across the
/// desktop-process launch that follows, overflowing the task stack (KI-2014;
/// pinned by the `nt-desktop-launch` stack chain). # C: O(monitors) on first use
#[inline(never)]
pub(crate) fn ensure_desktop_windows(desktop: &sched::nt_object::NtDesktop) {
    let _ = desktop.windows_or_init(|| Arc::new(ipc::win32_window::DesktopWindows::from_state(desktop_state(desktop))));
}

/// The queue wait list IS the process NT-object fanout list, so a thread
/// parked in `MsgWaitForMultipleObjectsEx` is woken by a queue post and by an
/// object another thread signals, from one wait.
#[inline(never)]
fn new_entry(group: &Arc<sched::thread_group::ThreadGroup>) -> GuiEntry {
    GuiEntry { group: Arc::downgrade(group), windows: desktop_view(group),
        menus: ipc::win32_menu::MenuManager::new(), accelerators: ipc::win32_accel::AcceleratorTables::new(), dpi_context: 0, wait: group.nt_handles().waiter_list(),
        foreground: false, native: false, positions: Vec::new(), sent: send::Queue::new(), redraw: redraw::Queue::new(), paint_callbacks: paint_callbacks::Queue::new(), client_procs_w: 0, builtins_claimed: 0, init_callback_issued: false, contexts: ipc::win32_imc::InputContexts::new(), defer: ipc::win32_window::DeferBatches::new(), startup_info_flags: 0, process_layout: 0, startup_show_window: 0, startup_info_loaded: false, menu_tracking: None, menu_track: None, idle: false, key_menu: ipc::win32_window::nonclient_menu::KeyMenuLatch::default(), sys_key: super::key_message::SysKeyLatch::default(), hardware: None, last_click: None, thunk_lock: 0, clip_cache: ipc::win32_window::ClientCache::new() }

}

/// Index of the calling process's entry, created on first use: the one
/// find-or-create owner of the process GUI record. Never inlined: it builds a
/// whole `GuiEntry` (~3 KiB) as a temporary, and the open-coded copies this
/// replaced reserved that size in 31 window-call frames, including the
/// GetDesktopWindow path that launches the desktop process (KI-1391).
/// # C: O(N_nt_processes)
#[inline(never)]
pub(in crate::nt_window) fn entry_index(entries: &mut Vec<GuiEntry>, group: &Arc<sched::thread_group::ThreadGroup>) -> usize {
    entries.retain(|entry| entry.group.upgrade().is_some());
    if let Some(index) = entries.iter().position(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, group))) { return index; }
    entries.push(new_entry(group));
    entries.len() - 1
}

/// Run one closure against the calling NT process's whole GUI record,
/// creating it on first use. State that lives beside the window manager on the
/// record — the input contexts, the send queue — is reached through this.
/// # C: O(N_nt_processes)
pub(in crate::nt_window) fn with_entry<T>(f: impl FnOnce(&mut GuiEntry) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    let index = entry_index(&mut entries, &group);
    Some(f(&mut entries[index]))
}

/// Run one closure against the calling NT process's mutable GUI state,
/// creating the entry on first use. # C: O(N_nt_processes)
pub(super) fn with_state_mut<T>(f: impl FnOnce(&mut ipc::win32_window::WindowManager) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    let index = entry_index(&mut entries, &group);
    let value = f(&mut entries[index].windows.lock());
    Some(value)
}

/// Run one closure against the calling NT process's GUI state. # C: O(N_nt_processes)
pub(super) fn with_state<T>(f: impl FnOnce(&ipc::win32_window::WindowManager) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let value = f(&entry.windows.lock());
    Some(value)
}

/// Calling thread id, as the window manager keys its queues. # C: O(1)
pub(super) fn current_tid() -> Option<u64> {
    sched::live::current().filter(|task| task.is_nt_personality()).map(|task| task.tid as u64)
}

/// The wait lists of every process on the desktop entry `index` is attached
/// to: a change to the desktop's window state can queue work for any of its
/// threads, and each process parks on its own list. # C: O(N_nt_processes)
pub(in crate::nt_window) fn desktop_waits(entries: &[GuiEntry], index: usize) -> Vec<Arc<sched::live::WaitList>> {
    let Some(this) = entries.get(index) else { return Vec::new(); };
    entries.iter().filter(|entry| entry.windows.same_desktop(&this.windows)).map(|entry| Arc::clone(&entry.wait)).collect()
}

/// Index of the entry of the process that created `window`, on whichever
/// desktop holds it. # C: O(N_nt_processes * N_windows)
pub(in crate::nt_window) fn window_owner_index(entries: &[GuiEntry], window: ipc::win32_window::WindowId) -> Option<usize> {
    let process = entries.iter().find_map(|entry| entry.windows.desktop().lock().get(window).map(|record| record.process))?;
    entries.iter().position(|entry| entry.windows.process() == process && entry.group.strong_count() > 0)
}

/// Run one closure against the calling NT process's GUI state and wake every
/// thread parked on its desktop's queues, as any state change that queues a
/// message must: the message may be for another process's thread.
/// # C: O(N_nt_processes + N_waiters)
pub(super) fn with_state_waking<T>(f: impl FnOnce(&mut ipc::win32_window::WindowManager) -> T) -> Option<T> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let group = Arc::clone(&cur.thread_group);
    let (value, waits) = {
        let mut entries = GUI.lock();
        let index = entry_index(&mut entries, &group);
        let value = f(&mut entries[index].windows.lock());
        (value, desktop_waits(&entries, index))
    };
    for wait in waits { wait.wake_all(); }
    Some(value)
}


/// Post `message` to `window` on whichever desktop holds it and wake the
/// threads of that desktop. The thread-less desktop window has no queue and
/// is refused, as is a window no desktop holds any longer.
/// Needs no calling task: the desktop close posts from a worker.
/// # C: O(N_nt_processes + N_windows + N_queues); # Ctx: no GUI lock held
pub(in crate::nt_window) fn post_to_owner(window: ipc::win32_window::WindowId, message: ipc::win32_window::WinMessage) -> bool {
    let waits = {
        let mut entries = GUI.lock();
        entries.retain(|entry| entry.group.upgrade().is_some());
        let Some(index) = window_owner_index(&entries, window) else { return false; };
        if entries[index].windows.lock().post_to_window(window, message).is_err() { return false; }
        desktop_waits(&entries, index)
    };
    for wait in waits { wait.wake_all(); }
    true
}
