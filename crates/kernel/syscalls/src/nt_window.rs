//! NT GUI adapter: per-process GUI records over each desktop's one window
//! tree and its thread message queues.

// Window callback completion is currently an x86-64 Windows-personality path;
// AArch64 is compile-only and retains the shared module without treating its
// intentionally undispatched callback helpers as missing implementation.
#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use sync::{Spinlock, TaskList as GuiLockClass};
use syscall::nt::{self, NtCall, NtWindowCall, NtWindowMessage};
#[path = "nt_window/owner.rs"]
pub(crate) mod owner;
#[path = "nt_window/class_background.rs"]
mod class_background;
pub(crate) use class_background::{register_class_desc_for_current, release_process_classes, class_background_for_current, class_description_by_atom_for_current, dpi_context_for_current, set_dpi_context_for_current, set_thunk_lock_for_current, set_thread_dpi_context_for_current, creation_dpi_context_for_current};
#[path = "nt_window/client_procs.rs"]
mod client_procs;
pub(crate) use client_procs::{publish_client_procs_for_current, claim_builtin_registration_for_current, claim_init_builtin_classes_callback_for_current, alloc_winproc_for_current, dialog_proc_for_current};
#[cfg(target_os = "oxide-kernel")]
pub(crate) use client_procs::publish_builtin_winprocs_for_current;
#[path = "nt_window/user_input.rs"]
pub(crate) mod user_input;
#[cfg(target_os = "oxide-kernel")]
#[path = "nt_window/ime_rect.rs"]
mod ime_rect;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use ime_rect::set_ime_composition_rect_for_current;
#[cfg(target_os = "oxide-kernel")]
#[path = "nt_window/thread_notify.rs"]
mod thread_notify;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use thread_notify::{mark_exiting_thread_for_current, thread_detach_for_current, send_display_change};

#[cfg(target_os = "oxide-kernel")]
#[path = "nt_window/access.rs"]
mod access;
#[path = "nt_window/families.rs"]
mod families;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use families::*;
#[path = "nt_window/class_long.rs"]
mod class_long_state;
pub(crate) use class_long_state::{class_long_for_current, set_class_long_for_current, exchange_class_menu_name_for_current, class_cursor_for_current, shared_oem_cursor_for_current, set_current_cursor_for_current, current_cursor_for_current};
#[path = "nt_window/erase_background.rs"]
mod erase_background;
#[cfg(target_os = "oxide-kernel")]
#[path = "nt_window/default_paint.rs"]
mod default_paint;
#[path = "nt_window/control.rs"]
mod control;
// The one activation owner: active window and foreground process.
#[path = "nt_window/activation.rs"]
pub(crate) mod activation;
// SetWindowLong's style and parent-slot owner transaction.
#[path = "nt_window/style_long.rs"]
mod style_long;
pub(crate) mod control_color;
pub(crate) mod paint;
// Window-procedure calls through the synchronous callback (`31fd`).
pub(crate) mod winproc;
// Window-manager internal messages, each handed to the owner of its work.
pub(crate) mod internal_message;
pub(crate) mod paintlease;
pub(crate) mod property;
pub(crate) mod redraw;
pub(crate) mod caret;
pub(crate) mod settings;
pub(crate) mod paint_callbacks;
pub(crate) mod paint_prepare;
mod paint_cleanup;
pub(crate) mod scroll;
mod nonclient;
mod dc_lease;
pub(crate) use dc_lease::dc_lease_context_for_current;
pub(crate) use nonclient::nonclient_scroll_context_for_current;
pub(crate) use control::{set_control_id_for_current, get_window_long_for_current, set_window_long_with_encoding_for_current};
#[path = "nt_window/teardown.rs"]
mod teardown;
pub(crate) use teardown::cleanup_thread_at_exit;
#[path = "nt_window/creation_metadata.rs"]
mod creation_metadata;
#[path = "nt_window/desktop.rs"]
pub(crate) mod desktop;
#[path = "nt_window/rect_query.rs"]
pub(crate) mod rect_query;
pub(crate) use creation_metadata::{set_creation_metadata_current, set_message_only_current, window_call_context_current};
#[path = "nt_window/retrieval.rs"]
mod retrieval;
#[path = "nt_window/hardware.rs"]
mod hardware;
pub(crate) use retrieval::retrieve_raw;
#[path = "nt_window/position.rs"]
pub(crate) mod position;
#[path = "nt_window/send.rs"]
pub(crate) mod send;
pub(crate) use position::{position_context_for_current, position_apply_for_current};

#[path = "nt_window/create_lifecycle.rs"]
mod create_lifecycle;
#[path = "nt_window/create.rs"]
mod create;
#[path = "nt_window/bridge.rs"]
pub(crate) mod bridge;
#[path = "nt_window/icon_display.rs"] pub(crate) mod icon_display;
#[path = "nt_window/dwm_frame.rs"] mod dwm_frame;
#[path = "nt_window/client_surface.rs"] pub(crate) mod client_surface;
#[path = "nt_window/icon_choice.rs"]
mod icon_choice;
#[path = "nt_window/geom_trace.rs"]
mod geom_trace;
#[path = "nt_window/keyboard.rs"]
mod keyboard;
#[path = "nt_window/key_message.rs"]
pub(crate) mod key_message;
#[path = "nt_window/query.rs"]
mod query;
#[path = "nt_window/imc.rs"]
pub(crate) mod imc;
pub(crate) use query::hwnd_snapshot_for_current;
#[path = "nt_window/accel.rs"]
mod accel;
pub(crate) use accel::{accel_create_for_current, accel_copy_for_current, accel_destroy_for_current, accel_target_for_current};
pub(crate) use keyboard::{get_key_state_current, get_async_key_state_current,
    get_keyboard_state_current, keyboard_state_current, set_keyboard_state_current, async_keyboard_state_current};
pub(crate) use bridge::handle_event as compositor_event;
pub(crate) use create_lifecycle::{CreateReturnConvention, CreateStructArgs};
pub(crate) use create::create_window_for_current;
#[path = "nt_window/destroy.rs"] mod destroy;
#[path = "nt_window/parent_notify.rs"] mod parent_notify;
#[path = "nt_window/release.rs"] mod release;
const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_NO_MORE_ENTRIES: u64 = 0x8000_001a;
const STATUS_QUOTA_EXCEEDED: u64 = 0xc000_0044;
const STATUS_ALERTED: u64 = 0x0000_0101;

struct GuiEntry { group: Weak<sched::thread_group::ThreadGroup>,
    /// This process's access to its desktop's one window tree (`owner`).
    windows: ipc::win32_window::WindowView, menus: ipc::win32_menu::MenuManager, accelerators: ipc::win32_accel::AcceleratorTables, dpi_context: u32, wait: Arc<sched::live::WaitList>, foreground: bool,
    /// Last window call found no compositor binding: native input path.
    native: bool,
    /// Position transactions running on this process's threads that a nested
    /// position on the same window must see (`position::live`).
    positions: Vec<position::InFlight>, sent: send::Queue, redraw: redraw::Queue, paint_callbacks: paint_callbacks::Queue,
    /// Client procedure array user32 published, and whether the builtin
    /// classes it names have already been registered for this process.
    client_procs_w: u64, builtins_registered: bool, init_callback_issued: bool,
    /// Input-context objects this process owns, one default per thread.
    contexts: ipc::win32_imc::InputContexts,
    /// Open deferred window-position batches of this process.
    defer: ipc::win32_window::DeferBatches,

    /// Process startup-info flags the window manager mirrors, and the default
    /// display layout new device contexts inherit.
    startup_info_flags: u32, process_layout: u32,
    /// The startup show command, and whether both startup words have been
    /// read from the process parameters yet (`show_window`).
    startup_show_window: u32, startup_info_loaded: bool,
    /// The menu-tracking session this thread is running, if any.
    menu_tracking: Option<menu_raw::session::MenuCancel>,
    /// The resumable tracking loop of the thread running a modal menu, parked
    /// here while the window procedure one of its steps entered runs.
    /// Boxed: the parked loop is taken out and put back at every step, and a
    /// by-value move of it would spill the whole thing onto the kernel stack
    /// of a path that is already one of the deepest in the tree.
    menu_track: Option<alloc::boxed::Box<menu_raw::session::PendingTrack>>,
    /// Alt and F10 open a menu bar on release, so the press is latched here
    /// until the release or the key that cancels it arrives.
    key_menu: ipc::win32_window::nonclient_menu::KeyMenuLatch,
    /// Desktop key state and the Alt latch that decide whether one hardware
    /// key transition is an ordinary or a system message, and which character
    /// message the text following it becomes.
    sys_key: key_message::SysKeyLatch,
    /// Latched once any thread of this process has drained its input, which is
    /// what an input-idle wait on the process waits for. Nothing clears it.
    idle: bool,
    /// The retrieval-time hardware ladder of the thread processing an input
    /// message, parked here while the window procedure one of its steps
    /// entered runs.
    hardware: Option<hardware::PendingHardware>,
    /// The click this process last handed over, which the next one is paired
    /// with to recognise a double click.
    last_click: Option<ipc::win32_window::hardware::ClickRecord>,
    /// The 16-bit thunk-lock callback the client registered, and the
    /// per-thread DPI awareness contexts overriding the process one.
    thunk_lock: u64 }
// GUI entry table; its guard republishes native key routing.
#[path = "nt_window/gui_lock.rs"] mod gui_lock; use gui_lock::GUI;
#[cfg(target_os = "oxide-kernel")]
static USER_ATOMS: Spinlock<ipc::win32_window::UserAtomTable, GuiLockClass> = Spinlock::new(ipc::win32_window::UserAtomTable::new());
static USER_SETTINGS: Spinlock<ipc::win32_window::UserSettings, GuiLockClass> = Spinlock::new(ipc::win32_window::UserSettings::new());
/// Tick count of the most recent keyboard or pointer input on the desktop.
/// One desktop-wide value, which is what the idle timer measures.
static LAST_INPUT_MS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Stamp the arrival of user input. # C: O(1)
pub(crate) fn note_user_input() {
    LAST_INPUT_MS.store(timekeeper::monotonic_ns().saturating_div(1_000_000) as u32, core::sync::atomic::Ordering::Relaxed);
}

/// Tick count at which the desktop last saw keyboard or pointer input.
/// # C: O(1)
pub(crate) fn last_input_time() -> u32 { LAST_INPUT_MS.load(core::sync::atomic::Ordering::Relaxed) }

/// Session keyboard auto-repeat setting; the answer reports the previous
/// value, as the reference's server request does. # C: O(1)
pub(crate) fn set_keyboard_auto_repeat(enable: bool) -> bool { USER_SETTINGS.lock().set_keyboard_auto_repeat(enable) }

/// Whether held keys repeat for this session. # C: O(1)
pub(crate) fn keyboard_auto_repeat() -> bool { USER_SETTINGS.lock().keyboard_auto_repeat() }

/// Publish the session desktop pattern into the caller's buffer, answering the
/// character count written. A session with no pattern writes nothing and
/// answers zero. # C: O(DESK_PATTERN_CHARS) plus bounded usercopy
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn desk_pattern_to_user(destination: u64, chars: usize) -> u64 {
    let pattern = { let settings = USER_SETTINGS.lock(); let pattern = settings.desk_pattern(); pattern[..pattern.len().min(chars)].to_vec() };
    if pattern.is_empty() { return 0; }
    let mut bytes = Vec::with_capacity(pattern.len() * 2);
    for unit in &pattern { bytes.extend_from_slice(&unit.to_le_bytes()); }
    if uaccess::copy_to_user(destination, &bytes).is_err() { return 0; }
    pattern.len() as u64
}

#[cfg(target_os = "oxide-kernel")]
static CLIPBOARD: Spinlock<ipc::win32_window::ClipboardManager, GuiLockClass> = Spinlock::new(ipc::win32_window::ClipboardManager::new());

/// Register one system-wide message name in the canonical user atom table.
/// # C: O(N_user_atoms * N_name)
#[cfg(target_os = "oxide-kernel")]
pub fn register_window_message_for_current(name: &[u16]) -> Option<u16> {
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return None; }
    USER_ATOMS.lock().register(name)
}

/// Resolve a visible window rectangle from the current NT process's canonical HWND state. # C: O(N_process_gui_states + N_windows)
pub fn window_rect_for_current(hwnd: u32) -> Option<(ipc::win32_window::WindowRect, bool)> {
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return None; }
    let group = Arc::clone(&cur.thread_group);
    let window = ipc::win32_window::WindowId::from_raw(hwnd)?;
    let mut entries = GUI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let index = entries.iter().position(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))?;
    let state = &entries[index].windows.lock();
    let record = state.get(window)?;
    Some((state.rect(window)?, record.is_visible()))
}

/// Placement reads only the canonical record and rectangle. # C: O(processes + windows)
pub(crate) fn placement_context_for_current(hwnd: u64) -> Option<crate::nt_wine_window::placement::Context> {
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return None; }
    let id = ipc::win32_window::WindowId::from_raw(u32::try_from(hwnd).ok()?)?;
    let entries = GUI.lock();
    let entry = entries.iter().find(|entry| entry.group.ptr_eq(&Arc::downgrade(&cur.thread_group)))?;
    let state = entry.windows.lock();
    let record = state.get(id)?;
    let context = crate::nt_wine_window::placement::Context {
        rect: state.rect(id)?, style: record.style, ex_style: record.ex_style,
    };
    Some(context)
}

#[path = "nt_window/native_input.rs"] mod native_input;
#[path = "nt_window/raw_dispatch.rs"] mod raw_dispatch;

// Module manifest: dispatch routes canonical GUI operations; menu owns menu adapters.
#[path = "nt_window/dispatch.rs"]
mod dispatch;
// The one default window procedure: every default-procedure message enters here.
#[cfg(target_os = "oxide-kernel")]
#[path = "nt_window/def_window_proc.rs"]
mod def_window_proc;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use def_window_proc::for_current as def_window_proc_for_current;
// The one EnableWindow owner: WM_CANCELMODE before a disable, the
// WS_DISABLED edit, then the transition's notifications.
#[path = "nt_window/enable_window.rs"]
pub(crate) mod enable_window;
// The one ShowWindow owner: every show, MINMAXINFO and default
// WM_WINDOWPOSCHANGING enters here.
#[path = "nt_window/show_window.rs"]
pub(crate) mod show_window;
// The pump profile is a diagnostic: `debug-winpump` selects the reporting
// implementation, and its absence selects the empty one, so no call site
// carries the feature test.
#[path = "nt_window/pump_trace.rs"]
pub(crate) mod pump_trace;
#[path = "nt_window/pump_trace_off.rs"]
pub(crate) mod pump_trace_off;
#[cfg(feature = "debug-winpump")]
pub(crate) use pump_trace as pump_profile;
#[cfg(not(feature = "debug-winpump"))]
pub(crate) use pump_trace_off as pump_profile;
pub use dispatch::dispatch;

/// Write the caller's whole `MSG`: the retrieved message with the time and
/// screen point its queue entry carried. # C: O(1)
fn copy_message(destination: syscall::UserPtr<NtWindowMessage>, message: ipc::win32_window::WinMessage,
    stamp: ipc::win32_window::MessageStamp) -> Result<(), syscall::Errno> {
    const _: () = assert!(core::mem::size_of::<NtWindowMessage>() == crate::nt_wine_window::msg_filter::MSG_BYTES);
    uaccess::copy_to_user(destination.as_u64(), &crate::nt_wine_window::msg_filter::encode(message, stamp.time, stamp.pt))
}

fn valid_window(hwnd: u64) -> Option<ipc::win32_window::WindowId> {
    (hwnd <= u32::MAX as u64).then(|| ipc::win32_window::WindowId::from_raw(hwnd as u32)).flatten()
}

fn message_filter(state: &ipc::win32_window::WindowManager, hwnd: u64, first: u32, last: u32) -> Option<ipc::win32_window::MessageFilter> {
    if hwnd > u32::MAX as u64 { return None; }
    let hwnd = ipc::win32_window::WindowId::from_raw(hwnd as u32);
    if state.validate_message_filter(hwnd).is_err() { return None; }
    Some(ipc::win32_window::MessageFilter { hwnd, first, last })
}

fn copy_rect(destination: syscall::UserPtr<syscall::nt::NtWindowRect>, value: ipc::win32_window::WindowRect) -> u64 {
    let fields = [value.left.to_le_bytes(), value.top.to_le_bytes(), value.right.to_le_bytes(), value.bottom.to_le_bytes()];
    let mut bytes = [0u8; 16];
    for (index, field) in fields.iter().enumerate() { bytes[index * 4..index * 4 + 4].copy_from_slice(field); }
    if uaccess::copy_to_user(destination.as_u64(), &bytes).is_err() { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
}

fn read_rect(source: syscall::UserPtr<syscall::nt::NtWindowRect>) -> Option<ipc::win32_window::WindowRect> {
    let mut bytes = [0u8; 16];
    uaccess::copy_from_user(&mut bytes, source.as_u64()).ok()?;
    let field = |index: usize| i32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
    Some(ipc::win32_window::WindowRect { left: field(0), top: field(1), right: field(2), bottom: field(3) })
}

/// Name of one system-wide user atom, copied into `out`. # C: O(N_user_atoms)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn user_atom_name(atom: u16, out: &mut Vec<u16>) -> Option<()> {
    let cur = sched::live::current().filter(|task| task.is_nt_personality())?;
    let _ = cur;
    let atoms = USER_ATOMS.lock();
    let name = atoms.name(atom)?;
    out.try_reserve_exact(name.len()).ok()?;
    out.extend_from_slice(name);
    Some(())
}

/// Unregister one process-local Wine class through the canonical owner.
/// # C: O(N_process_gui_states + N_classes + N_windows)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn unregister_class_for_current(name: &[u16], instance: u64) -> bool {
    let Some(cur) = sched::live::current() else { return false; };
    if !cur.is_nt_personality() { return false; }
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let Some(index) = entries.iter().position(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group))) else { return false; };
    let Ok(atom) = entries[index].windows.lock().unregister_class_from(name, instance) else { return false; };
    drop(entries);
    USER_ATOMS.lock().release_class_atom(atom);
    true
}

#[path = "nt_window/menu.rs"]
mod menu;
pub(crate) use menu::*;
#[path = "nt_window/menu_item_info.rs"]
mod menu_item_info;
pub(crate) use menu_item_info::*;

#[path = "nt_window/message_queue.rs"]
pub(crate) mod message_queue;

#[path = "nt_window/timer.rs"]
pub(crate) mod timer;

#[path = "nt_window/update_region.rs"]
pub(crate) mod update_region;

#[cfg(target_os = "oxide-kernel")]
#[path = "nt_window/menu_draw.rs"]
pub(crate) mod menu_draw;
#[path = "nt_window/caption.rs"]
pub(crate) mod caption;

#[path = "nt_window/sys_colors.rs"]
pub(crate) mod sys_colors;

#[path = "nt_window/paint_trace.rs"]
pub(crate) mod paint_trace;

#[cfg(target_os = "oxide-kernel")]
#[path = "nt_window/nonclient_frame.rs"]
pub(crate) mod nonclient_frame;

#[path = "nt_window/menu_raw.rs"]
pub(crate) mod menu_raw;

#[path = "nt_window/display.rs"]
pub(crate) mod display;

#[path = "nt_window/drag.rs"]
pub(crate) mod drag;

#[path = "nt_window/draw_icon.rs"]
pub(crate) mod draw_icon;

/// Create a Wine window by resolving its registered class in the canonical
/// process window owner; a dead parent or owner is reported before an
/// unknown class. # C: O(N_process_gui_states + N_classes + N_windows)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn create_class_window_for_current(name: &[u16], parent: u64, owner: u64) -> Result<u64, ipc::win32_window::WindowError> {
    use ipc::win32_window::WindowError;
    let cur = sched::live::current().filter(|task| task.is_nt_personality()).ok_or(WindowError::InvalidParameter)?;
    // The desktop window names the root: a top-level window with no owner.
    let parent = tree_parent(parent).ok_or(WindowError::InvalidParent)?;
    let owner = tree_parent(owner).ok_or(WindowError::InvalidParent)?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    let index = crate::nt_window::owner::entry_index(&mut entries, &group);
    if owner.is_some_and(|owner| entries[index].windows.lock().get(owner).is_none()) { return Err(WindowError::InvalidParent); }
    let value = entries[index].windows.lock().create_class(cur.tid as u64, parent, name).map(|window| window.raw() as u64);
    value
}

/// Create a Wine window after resolving an integer-resource class atom in the
/// canonical process window owner. # C: O(N_process_gui_states + N_classes + N_windows)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn create_class_window_by_atom_for_current(atom: u16, parent: u64, owner: u64) -> Result<u64, ipc::win32_window::WindowError> {
    use ipc::win32_window::WindowError;
    let cur = sched::live::current().filter(|task| task.is_nt_personality()).ok_or(WindowError::InvalidParameter)?;
    // The desktop window names the root: a top-level window with no owner.
    let parent = tree_parent(parent).ok_or(WindowError::InvalidParent)?;
    let owner = tree_parent(owner).ok_or(WindowError::InvalidParent)?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    let index = crate::nt_window::owner::entry_index(&mut entries, &group);
    if owner.is_some_and(|owner| entries[index].windows.lock().get(owner).is_none()) { return Err(WindowError::InvalidParent); }
    let value = entries[index].windows.lock().create_class_atom(cur.tid as u64, parent, atom).map(|window| window.raw() as u64);
    value
}

/// Read the registered class name associated with one canonical HWND.
/// # C: O(N_process_gui_states + N_windows + N_classes)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn window_class_name_for_current(hwnd: u64) -> Option<Vec<u16>> {
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() || hwnd > u32::MAX as u64 { return None; }
    let window = ipc::win32_window::WindowId::from_raw(hwnd as u32)?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let index = entries.iter().position(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))?;
    let value = entries[index].windows.lock().class_name(window).map(|name| name.to_vec());
    value
}

/// Resolve canonical class metadata for Wine's class-information query, the
/// procedure in the caller's flavour.
/// # C: O(N_process_gui_states + N_classes)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn class_info_for_current(name: &[u16], instance: u64, ansi: bool) -> Option<(u16, u64, Vec<u16>, u32)> {
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return None; }
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let index = entries.iter().position(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))?;
    let state = entries[index].windows.lock();
    let (atom, wndproc, class_name) = state.class_info_from(name, instance)?;
    Some((atom, state.get_winproc(wndproc, ansi), class_name.to_vec(), state.class_extra_by_atom(atom)?))
}

/// Resolve canonical class metadata for an integer-resource class atom.
/// # C: O(N_process_gui_states + N_classes)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn class_info_by_atom_for_current(atom: u16, ansi: bool) -> Option<(u16, u64, Vec<u16>, u32)> {
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return None; }
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let index = entries.iter().position(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group)))?;
    let state = entries[index].windows.lock();
    let (atom, wndproc, class_name) = state.class_info_by_atom(atom)?;
    Some((atom, state.get_winproc(wndproc, ansi), class_name.to_vec(), state.class_extra_by_atom(atom)?))
}

/// Replace text while keeping the mutation inside the canonical window owner.
/// # C: O(N_process_gui_states + N_windows + N_text)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn set_window_text_for_current(hwnd: u64, text: &[u16]) -> Result<(), ()> {
    let cur = sched::live::current().ok_or(())?;
    if !cur.is_nt_personality() || hwnd > u32::MAX as u64 { return Err(()); }
    let window = ipc::win32_window::WindowId::from_raw(hwnd as u32).ok_or(())?;
    let group = Arc::clone(&cur.thread_group);
    let mut entries = GUI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let index = entries.iter().position(|entry| entry.group.upgrade().is_some_and(|candidate| Arc::ptr_eq(&candidate, &group))).ok_or(())?;
    let value = entries[index].windows.lock().set_text(window, text).map_err(|_| ());
    value
}

