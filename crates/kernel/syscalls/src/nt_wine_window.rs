//! Wine x86-64 win32u syscall ordinal adapter.

use syscall::{nt::{NtCall, NtService}, SyscallArgs};

// PFN ABI normalization and table bounds, shared with the RTL entry.
pub(crate) mod pfn;
pub(crate) mod metrics;
pub(crate) mod hwnd_call;
pub(crate) mod msg_filter;
pub(crate) mod no_param;
pub(crate) mod one_param;
pub(crate) mod two_param;
pub(crate) mod accel_raw;
pub(crate) mod dpi_context;
pub(crate) mod builtin_classes;
pub(crate) mod unclaimed;
pub(crate) mod user_write;
pub(crate) mod clipboard_raw;
pub(crate) mod atom_raw;
pub(crate) mod hook_raw;
pub(crate) mod window_raw;
pub(crate) mod station_raw;
mod geometry;
mod create_menu;
pub(crate) use create_menu::HWND_MESSAGE;
mod hwnd_param;
mod long_raw;
mod class_raw;
pub(crate) mod cursor_raw;
mod cursor_icon_raw;
mod input_raw;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use input_raw::kernel::track_mouse_event_for;
pub(crate) mod drag_raw;
pub(crate) mod draw_icon_raw;
mod keyboard_raw;
mod rawinput_raw;
mod pointer_raw;
#[cfg(target_os = "oxide-kernel")]
mod message_send;
pub(crate) mod placement;
pub(crate) mod position;
pub(crate) mod gdi_raw;
mod gdi_route;
mod bitmap_raw;
pub(crate) mod input_context;
pub(crate) mod query_window;

pub(crate) mod device_caps;

mod gdi_bitmap_raw;
pub(crate) use gdi_bitmap_raw::kernel::read_dib_pattern;
mod brush_raw;
mod clip_raw;
#[cfg(target_os = "oxide-kernel")]
mod property_raw;
#[cfg(target_os = "oxide-kernel")]
mod caret_raw;
#[path = "nt_wine_window/object_raw.rs"]
mod object_raw;
#[cfg(target_os = "oxide-kernel")]
mod create_context;

#[cfg(target_os = "oxide-kernel")]
mod create_abi;
pub(crate) mod create_error;
mod raw_class;
#[cfg(target_os = "oxide-kernel")]
pub(crate) mod raw_callback;
#[path = "nt_wine_window/raw_gather.rs"]
pub(crate) mod raw_gather;
pub(crate) mod raw_args;

#[path = "nt_wine_window/queue_raw.rs"]
pub(crate) mod queue_raw;

// The one routing chain both ordinal entries walk.
#[path = "nt_wine_window/chain.rs"]
pub(crate) mod chain;

const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
const STATUS_SUCCESS: u64 = 0;

#[cfg(test)]
use gdi_raw::{GET_TEXT_METRICS_W as WINE_GET_TEXT_METRICS, GET_TEXT_EXTENT_EX_W as WINE_GET_TEXT_EXTENT_EX};
// Wine's NtUserCallWindowProc selector, passed as the NtUserMessageCall type.
const WINE_CALL_WINDOW_PROC: u64 = 0x02ab;
// Wine's builtin DefWindowProc selector, passed through the same syscall.
const WINE_DEF_WINDOW_PROC: u64 = 0x029e;
/// `NtUserDesktopWindowProc`: the desktop window's procedure (`31fl§6`).
const WINE_DESKTOP_WINDOW_PROC: u64 = 0x029d;
// The builtin popup-menu class procedure, reached the same way.
const WINE_POPUP_MENU_WND_PROC: u64 = 0x029c;

const WM_TIMER: u32 = 0x0113;
fn message_field(base: u64, offset: u64) -> Option<u64> { base.checked_add(offset) }

/// `NtUserCallWindowProc`: fill the caller's `win_proc_params` from the
/// procedure word it already holds, through the one window-procedure header
/// owner; the client then dispatches the procedure itself. FALSE for a null
/// procedure or a record that cannot be read or written, which the client
/// takes as "nothing to call". # C: O(processes + windows) plus usercopy
#[cfg(target_os = "oxide-kernel")]
pub(super) fn initialize_window_proc_params(pointer: u64, hwnd: u64, message: u64,
                                             wparam: u64, lparam: u64, ansi: u64) -> u64 {
    let Ok(func) = uaccess::get_user_u64(pointer) else { return 0; };
    let Some(header) = crate::nt_window::winproc::call_window_proc_header(func, hwnd, message as u32, wparam, lparam, ansi != 0)
        else { return 0; };
    u64::from(uaccess::copy_to_user(pointer, &header).is_ok())
}

#[cfg(target_os = "oxide-kernel")]
fn read_args(pointer: u64) -> Option<[u64; 17]> {
    let mut args = [0u64; 17];
    for (index, value) in args.iter_mut().enumerate() {
        let address = pointer.checked_add((index * 8) as u64)?;
        *value = uaccess::get_user_u64(address).ok()?;
    }
    Some(args)
}

#[cfg(target_os = "oxide-kernel")]
fn read_unicode_string(pointer: u64) -> Option<alloc::vec::Vec<u16>> {
    let length = read_user_u16(pointer)? as usize;
    if length == 0 || length & 1 != 0 || length > 512 { return None; }
    let buffer = uaccess::get_user_u64(pointer.checked_add(8)?).ok()?;
    if buffer == 0 { return None; }
    let mut value = alloc::vec::Vec::new();
    value.try_reserve_exact(length / 2).ok()?;
    for index in 0..length / 2 {
        value.push(read_user_u16(buffer.checked_add((index * 2) as u64)?)?);
    }
    Some(value)
}

/// Byte length of one counted string. # C: O(1)
#[cfg(target_os = "oxide-kernel")]
fn read_counted_length(pointer: u64) -> Option<usize> { read_user_u16(pointer).map(usize::from) }

#[cfg(target_os = "oxide-kernel")]
fn read_optional_unicode_string(pointer: u64) -> Option<alloc::vec::Vec<u16>> {
    if pointer == 0 { return Some(alloc::vec::Vec::new()); }
    let length = read_user_u16(pointer)? as usize;
    if length & 1 != 0 || length > 512 { return None; }
    if length == 0 { return Some(alloc::vec::Vec::new()); }
    let buffer = uaccess::get_user_u64(pointer.checked_add(8)?).ok()?;
    if buffer == 0 { return None; }
    let mut value = alloc::vec::Vec::new();
    value.try_reserve_exact(length / 2).ok()?;
    for index in 0..length / 2 { value.push(read_user_u16(buffer.checked_add((index * 2) as u64)?)?); }
    Some(value)
}

/// The client menu-name handle one registered class holds, or zero. The
/// handle is the client's own value and is never dereferenced here.
/// # C: O(N_process_gui_states + N_classes)
#[cfg(target_os = "oxide-kernel")]
fn class_menu_name(name: &[u16], instance: u64) -> u64 {
    let Some((atom, ..)) = crate::nt_window::class_info_for_current(name, instance, false) else { return 0; };
    crate::nt_window::class_description_by_atom_for_current(atom).map_or(0, |class| class.menu_name)
}

#[cfg(target_os = "oxide-kernel")]
fn read_user_u16(address: u64) -> Option<u16> {
    let mut bytes = [0u8; 2];
    uaccess::copy_from_user(&mut bytes, address).ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[cfg(target_os = "oxide-kernel")]
#[path = "nt_wine_window/dispatch.rs"]
mod dispatch;
#[cfg(target_os = "oxide-kernel")]
pub use dispatch::{dispatch, dispatch_raw_linux};

#[cfg(target_os = "oxide-kernel")]
fn draw_menu_bar_temp(args: &[u64; 17]) -> u64 {
    if args[2] == 0 { return 0; }
    let menu = if args[3] != 0 { args[3] } else { crate::nt_window::window_menu_for_current(args[0]).unwrap_or(0) };
    let Some(rect) = crate::nt_window::menu_bar_rect_for_current_menu(args[0], menu) else { return 0; };
    let mut raw = [0u8; 16];
    for (index, value) in [rect.left, rect.top, rect.right, rect.bottom].iter().enumerate() {
        raw[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    if uaccess::copy_to_user(args[2], &raw).is_err() { return 0; }
    // The caller's device context receives the bar itself, not only its size.
    if args[1] != 0 { crate::nt_window::menu_raw::bar::draw_into(args[0], args[1], rect); }
    rect.bottom.saturating_sub(rect.top) as u64
}

/// NtUserGetClassName. A buffer with no room beside the terminator is
/// refused first; a real-class query of a window a builtin control claimed
/// answers that control's class; an unknown window answers zero.
/// # C: O(N_windows + N_classes + name)
#[cfg(target_os = "oxide-kernel")]
fn get_class_name(args: &[u64; 17]) -> u64 {
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    if args[2] == 0 { return 0; }
    let Some(maximum) = message_field(args[2], 2).and_then(read_user_u16) else { return 0; };
    let Some(buffer) = message_field(args[2], 8).and_then(|address| uaccess::get_user_u64(address).ok()) else { return 0; };
    let Some(capacity) = builtin_classes::class_name_capacity(maximum) else {
        crate::nt_window::report_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    };
    let fnid = if args[1] as u32 != 0 { crate::nt_window::window_fnid_for_current(args[0]).unwrap_or(0) } else { 0 };
    let name: alloc::vec::Vec<u16> = if ipc::win32_window::fnid_proc_index(fnid).is_some() {
        let Some(real) = builtin_classes::real_class_name(fnid) else { crate::nt_window::report_last_error(ERROR_INVALID_PARAMETER); return 0; };
        real.encode_utf16().collect()
    } else {
        match crate::nt_window::window_class_name_for_current(args[0]) {
            Some(name) => name,
            None => { crate::nt_window::report_last_error(ERROR_INVALID_WINDOW_HANDLE); alloc::vec::Vec::new() }
        }
    };
    if buffer == 0 { return 0; }
    let copied = name.len().min(capacity);
    let mut bytes = alloc::vec::Vec::with_capacity((copied + 1) * 2);
    for unit in name.iter().take(copied).chain(core::iter::once(&0)) { bytes.extend_from_slice(&unit.to_le_bytes()); }
    if uaccess::copy_to_user(buffer, &bytes).is_err() { return 0; }
    copied as u64
}

/// The buffer pointer of one counted string, or zero. # C: O(1)
#[cfg(target_os = "oxide-kernel")]
fn unicode_string_buffer(pointer: u64) -> u64 {
    const UNICODE_STRING_BUFFER: u64 = 8;
    if pointer == 0 { return 0; }
    pointer.checked_add(UNICODE_STRING_BUFFER).and_then(|address| uaccess::get_user_u64(address).ok()).unwrap_or(0)
}

#[cfg(target_os = "oxide-kernel")]
fn get_class_info_ex(args: &[u64; 17]) -> u64 {
    let name = if args[1] <= u16::MAX as u64 { None } else {
        let Some(name) = read_unicode_string(args[1]) else { return 0; };
        Some(name)
    };
    // The builtin classes exist once the desktop window does; a dialog's
    // `#32770` is looked up here before any window of the process exists.
    if builtin_classes::query_resolves_desktop(name.as_deref()) { let _ = builtin_classes::kernel::get_desktop_window(); }
    let info = match name {
        None => crate::nt_window::class_info_by_atom_for_current(args[1] as u16, args[4] as u32 != 0),
        Some(name) => crate::nt_window::class_info_for_current(&name, args[0], args[4] as u32 != 0),
    };
    let Some((atom, wndproc, _, extra)) = info else { return 0; };
    let Some(class) = crate::nt_window::class_description_by_atom_for_current(atom) else { return 0; };
    if args[2] != 0 {
        use ipc::win32_window::class_info_abi::{self as abi, ClassInfoReply, REPLY_START};
        let user_module = sched::live::current().and_then(|cur| *cur.thread_group.nt_user_module.lock());
        let reply = ClassInfoReply { wndproc, cb_wnd_extra: extra,
            instance: abi::reply_instance(args[0], user_module), class_name: unicode_string_buffer(args[1]) };
        let bytes = abi::encode(&class, &reply);
        if uaccess::copy_to_user(args[2] + REPLY_START as u64, &bytes[REPLY_START..]).is_err() { return 0; }
    }
    // One pointer-wide slot holds the caller's own menu-name handle, which it
    // frees; the slot is a single variable of the caller's, so writing more
    // than one word into it overruns whatever sits beside it.
    if args[3] != 0 && uaccess::put_user_u64(args[3], class.menu_name).is_err() { return 0; }
    class.atom as u64
}


#[cfg(target_os = "oxide-kernel")]
fn translate_raw_message(pointer: u64) -> u64 {
    const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
    if pointer == 0 { return STATUS_INVALID_PARAMETER; }
    // The first 32 bytes of the x86-64 Windows MSG are the stable fields
    // shared with NtWindowMessage: HWND, message, wParam, and lParam.
    let mut bytes = [0u8; 32];
    if uaccess::copy_from_user(&mut bytes, pointer).is_err() { return STATUS_ACCESS_VIOLATION; }
    let hwnd = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let message = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let wparam = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let lparam = i64::from_le_bytes(bytes[24..32].try_into().unwrap());
    translate_message(hwnd, message, wparam, lparam)
}

/// TranslateMessage of one retrieved message, the ordinal's and every kernel
/// modal loop's: the character the thread's key state and layout make is
/// posted to the key message's own window (`kbd_layout::translate`).
/// # C: O(N_char_entries) plus the post
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn translate_message(hwnd: u64, message: u32, wparam: u64, lparam: i64) -> u64 {
    use crate::nt_window::user_input as owner;
    let translation = ipc::win32_window::kbd_layout::translate(message, wparam, lparam, |vkey, scan| {
        // Layout and held accent are read outside the key-state read; each
        // takes the GUI lock on its own.
        let layout = owner::keyboard_layout_object_for_current(0);
        let state = crate::nt_window::keyboard_state_current();
        let mut held = owner::take_held_accent_for_current();
        let typed = ipc::win32_window::kbd_layout::to_unicode(&layout, vkey, scan, &state, &mut held);
        owner::hold_accent_for_current(held);
        typed
    });
    for (character, unit, char_lparam) in translation.posts.into_iter().flatten() {
        crate::nt_window::position::dropdown_trace::sys_char(hwnd, character, unit);
        let _ = crate::nt_window::dispatch(NtCall {
            service: NtService::PostMessage,
            args: SyscallArgs { a0: hwnd, a1: character as u64, a2: unit, a3: char_lparam as u64, a4: 0, a5: 0 },
        });
    }
    translation.result as u64
}

#[cfg(target_os = "oxide-kernel")]
fn keyboard_query(ordinal: u64, value: u64) -> Option<u64> {
    use chain::tail::Keyboard;
    Some(match Keyboard::decode(ordinal)? {
        Keyboard::GetAsyncKeyState => crate::nt_window::get_async_key_state_current(value),
        Keyboard::GetKeyState => crate::nt_window::get_key_state_current(value),
        Keyboard::GetKeyboardState => crate::nt_window::get_keyboard_state_current(value),
        Keyboard::SetKeyboardState => crate::nt_window::set_keyboard_state_current(value),
    })
}

#[cfg(target_os = "oxide-kernel")]
fn win_bool(status: u64) -> u64 { (status == STATUS_SUCCESS) as u64 }

#[cfg(target_os = "oxide-kernel")]
pub(crate) mod paint;
#[cfg(target_os = "oxide-kernel")]
use paint::{begin_paint, end_paint};
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wine_user32_ordinals_match_the_generated_table() {
        assert_eq!(crate::nt_dc_raw::GET_DC, 0x13eb);
        assert_eq!(crate::nt_dc_raw::GET_DC_EX, 0x13ec);
        assert_eq!(crate::nt_dc_raw::RELEASE_DC, 0x1509);
        assert_eq!(WINE_GET_TEXT_METRICS, 0x1229);
        assert_eq!(WINE_GET_TEXT_EXTENT_EX, 0x1227);
        assert_eq!(WINE_DEF_WINDOW_PROC, 0x029e);
        assert_eq!(WINE_DESKTOP_WINDOW_PROC, 0x029d);
        assert_eq!(WINE_POPUP_MENU_WND_PROC, 0x029c);
        assert_eq!(WINE_CALL_WINDOW_PROC, 0x02ab);
    }

    #[test]
    fn message_offsets_fail_closed_on_pointer_wrap() {
        assert_eq!(message_field(u64::MAX, 0), Some(u64::MAX));
        assert_eq!(message_field(u64::MAX, 8), None);
        assert_eq!(message_field(u64::MAX - 24, 24), Some(u64::MAX));
    }

    #[test]
    fn wine_menuiteminfo_masks_match_win32_contract() {
        use ipc::win32_menu::item_info;
        assert_eq!(item_info::MIIM_STATE, 0x0000_0001);
        assert_eq!(item_info::MIIM_ID, 0x0000_0002);
        assert_eq!(item_info::MIIM_SUBMENU, 0x0000_0004);
        assert_eq!(item_info::MIIM_TYPE, 0x0000_0010);
        assert_eq!(item_info::MIIM_STRING, 0x0000_0040);
        assert_eq!(item_info::MIIM_FTYPE, 0x0000_0100);
        assert_eq!(item_info::MENUITEMINFO_BYTES, 80);
        assert_eq!(item_info::MENUITEMINFO_TYPE_MASK, 0x0000_6f64);
        assert_eq!(item_info::MENUITEMINFO_STATE_MASK & 0xffff, 0x0000_108b);
    }
}
