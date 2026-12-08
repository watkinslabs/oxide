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

const WINE_CREATE_WINDOW_EX: u64 = 0x136b;
const WINE_GET_MESSAGE: u64 = 0x141b;
const WINE_DESTROY_WINDOW: u64 = 0x1384;
const WINE_PEEK_MESSAGE: u64 = 0x14ca;
const WINE_POST_MESSAGE: u64 = 0x14d0;
const WINE_SHOW_WINDOW: u64 = 0x15bd;
const WINE_BEGIN_PAINT: u64 = 0x1327;
const WINE_END_PAINT: u64 = 0x13bc;
const WINE_GET_DC: u64 = 0x13eb;
const WINE_GET_DC_EX: u64 = 0x13ec;
const WINE_RELEASE_DC: u64 = 0x1509;
const WINE_SET_WINDOW_POS: u64 = 0x15a7;
const WINE_MOVE_WINDOW: u64 = 0x14ba;
#[cfg(test)]
use gdi_raw::{GET_TEXT_METRICS_W as WINE_GET_TEXT_METRICS, GET_TEXT_EXTENT_EX_W as WINE_GET_TEXT_EXTENT_EX};
const WINE_REGISTER_CLASS_EX: u64 = 0x14eb;
const WINE_DISPATCH_MESSAGE: u64 = 0x138b;
const WINE_MESSAGE_CALL: u64 = 0x14b5;
const WINE_GET_CLASS_NAME: u64 = 0x13d9;
const WINE_GET_CLASS_INFO_EX: u64 = 0x13d8;
const WINE_UNREGISTER_CLASS: u64 = 0x15df;
const WINE_REGISTER_WINDOW_MESSAGE: u64 = 0x1507;
const WINE_CLOSE_CLIPBOARD: u64 = 0x1351;
const WINE_OPEN_CLIPBOARD: u64 = 0x14c2;
// Wine's NtUserCallWindowProc selector, passed as the NtUserMessageCall type.
const WINE_CALL_WINDOW_PROC: u64 = 0x02ab;
// Wine's builtin DefWindowProc selector, passed through the same syscall.
const WINE_DEF_WINDOW_PROC: u64 = 0x029e;
/// `NtUserDesktopWindowProc`: the desktop window's procedure (`31fl§6`).
const WINE_DESKTOP_WINDOW_PROC: u64 = 0x029d;
// The builtin popup-menu class procedure, reached the same way.
const WINE_POPUP_MENU_WND_PROC: u64 = 0x029c;

// Wine's generated win32u syscall table assigns this ordinal to the raw
// four-argument client-table publication entry.
const WINE_NTUSER_INITIALIZE_CLIENT_PFN_ARRAYS: u64 = 0x147a;
const WINE_NTUSER_GET_SYSTEM_DPI_FOR_PROCESS: u64 = 0x144b;
const WINE_GET_WINDOW_PLACEMENT: u64 = 0x1463;
const WINE_SET_WINDOW_PLACEMENT: u64 = 0x15a6;
const WINE_GET_ASYNC_KEY_STATE: u64 = 0x13d0;
const WINE_GET_KEY_STATE: u64 = 0x1410;
const WINE_GET_KEYBOARD_STATE: u64 = 0x1414;
const WINE_SET_KEYBOARD_STATE: u64 = 0x1565;
const WINE_CHECK_MENU_ITEM: u64 = 0x1347;
const WINE_CREATE_MENU: u64 = 0x1366;
const WINE_CREATE_POPUP_MENU: u64 = 0x1368;
const WINE_DELETE_MENU: u64 = 0x1378;
const WINE_REMOVE_MENU: u64 = 0x151d;
const WINE_GET_MENU_BAR_INFO: u64 = 0x1418;
const WINE_GET_MENU_ITEM_RECT: u64 = 0x141a;
const WINE_DRAW_MENU_BAR: u64 = 0x139b;
const WINE_DRAW_MENU_BAR_TEMP: u64 = 0x139c;
const WINE_SET_ACTIVE_WINDOW: u64 = 0x1532;
const WINE_SET_FOCUS: u64 = 0x1557;
const WINE_TRANSLATE_MESSAGE: u64 = 0x15d8;
const WINE_DESTROY_MENU: u64 = 0x1382;
const WINE_ENABLE_MENU_ITEM: u64 = 0x13a7;
const WINE_SET_MENU: u64 = 0x1569;
const WINE_THUNKED_MENU_ITEM_INFO: u64 = 0x15d0;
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

/// Keep the raw ordinal admission decision independent of the kernel entry
/// body so hosted tests exercise the same claim boundary.
/// # C: O(1)
fn raw_ordinal_claimed(ordinal: u64) -> bool {
    matches!(ordinal,
        WINE_CREATE_WINDOW_EX | WINE_REGISTER_CLASS_EX | WINE_DISPATCH_MESSAGE | WINE_MESSAGE_CALL |
        WINE_GET_MESSAGE | WINE_DESTROY_WINDOW | WINE_PEEK_MESSAGE |
        WINE_POST_MESSAGE | WINE_SHOW_WINDOW | WINE_BEGIN_PAINT | WINE_END_PAINT |
        WINE_GET_DC | WINE_GET_DC_EX | WINE_RELEASE_DC |
        WINE_SET_WINDOW_POS | WINE_MOVE_WINDOW | WINE_SET_WINDOW_PLACEMENT | WINE_GET_ASYNC_KEY_STATE | WINE_GET_KEY_STATE |
        WINE_GET_KEYBOARD_STATE | WINE_SET_KEYBOARD_STATE |
        WINE_GET_CLASS_INFO_EX | WINE_GET_CLASS_NAME |
        WINE_REGISTER_WINDOW_MESSAGE |
        WINE_CLOSE_CLIPBOARD | WINE_OPEN_CLIPBOARD |
        WINE_NTUSER_INITIALIZE_CLIENT_PFN_ARRAYS |
        WINE_NTUSER_GET_SYSTEM_DPI_FOR_PROCESS | WINE_GET_WINDOW_PLACEMENT |
        WINE_CHECK_MENU_ITEM | WINE_CREATE_MENU | WINE_CREATE_POPUP_MENU | WINE_DELETE_MENU |
        WINE_REMOVE_MENU | WINE_GET_MENU_BAR_INFO | WINE_GET_MENU_ITEM_RECT | WINE_DRAW_MENU_BAR |
        WINE_DRAW_MENU_BAR_TEMP | WINE_SET_ACTIVE_WINDOW | WINE_SET_FOCUS | WINE_TRANSLATE_MESSAGE |
        WINE_DESTROY_MENU | WINE_ENABLE_MENU_ITEM | WINE_SET_MENU | WINE_THUNKED_MENU_ITEM_INFO |
        WINE_UNREGISTER_CLASS)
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
    Some(match ordinal {
        WINE_GET_ASYNC_KEY_STATE => crate::nt_window::get_async_key_state_current(value),
        WINE_GET_KEY_STATE => crate::nt_window::get_key_state_current(value),
        WINE_GET_KEYBOARD_STATE => crate::nt_window::get_keyboard_state_current(value),
        WINE_SET_KEYBOARD_STATE => crate::nt_window::set_keyboard_state_current(value),
        _ => return None,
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
        assert_eq![(WINE_CREATE_WINDOW_EX, 0x136b), (WINE_DESTROY_WINDOW, 0x1384), (WINE_GET_MESSAGE, 0x141b), (WINE_PEEK_MESSAGE, 0x14ca), (WINE_POST_MESSAGE, 0x14d0), (WINE_SHOW_WINDOW, 0x15bd), (WINE_BEGIN_PAINT, 0x1327), (WINE_END_PAINT, 0x13bc), (WINE_GET_DC, 0x13eb), (WINE_GET_DC_EX, 0x13ec), (WINE_RELEASE_DC, 0x1509), (WINE_SET_WINDOW_POS, 0x15a7), (WINE_GET_TEXT_METRICS, 0x1229), (WINE_GET_TEXT_EXTENT_EX, 0x1227), (WINE_REGISTER_CLASS_EX, 0x14eb), (WINE_DISPATCH_MESSAGE, 0x138b), (WINE_MESSAGE_CALL, 0x14b5), (WINE_GET_CLASS_NAME, 0x13d9), (WINE_GET_CLASS_INFO_EX, 0x13d8), (WINE_UNREGISTER_CLASS, 0x15df), (WINE_REGISTER_WINDOW_MESSAGE, 0x1507), (WINE_CLOSE_CLIPBOARD, 0x1351), (WINE_OPEN_CLIPBOARD, 0x14c2), (WINE_NTUSER_INITIALIZE_CLIENT_PFN_ARRAYS, 0x147a), (WINE_NTUSER_GET_SYSTEM_DPI_FOR_PROCESS, 0x144b), (WINE_GET_WINDOW_PLACEMENT, 0x1463), (no_param::ORDINAL, 0x133c), (one_param::ORDINAL, 0x133d), (two_param::ORDINAL, 0x133e), (WINE_CREATE_MENU, 0x1366), (WINE_CREATE_POPUP_MENU, 0x1368), (WINE_DELETE_MENU, 0x1378), (WINE_REMOVE_MENU, 0x151d), (WINE_DRAW_MENU_BAR, 0x139b), (WINE_DRAW_MENU_BAR_TEMP, 0x139c), (WINE_SET_ACTIVE_WINDOW, 0x1532), (WINE_SET_FOCUS, 0x1557), (WINE_TRANSLATE_MESSAGE, 0x15d8), (WINE_THUNKED_MENU_ITEM_INFO, 0x15d0)] .iter().for_each(|(actual, expected)| assert_eq!(*actual, *expected));
        assert_eq!(WINE_DEF_WINDOW_PROC, 0x029e);
        assert_eq!(WINE_DESKTOP_WINDOW_PROC, 0x029d);
        assert_eq!(WINE_POPUP_MENU_WND_PROC, 0x029c);
        assert_eq!(WINE_CALL_WINDOW_PROC, 0x02ab);
    }

    #[test]
    fn raw_ordinal_admission_has_positive_and_negative_controls() {
        assert!(raw_ordinal_claimed(WINE_GET_MESSAGE));
        assert!(raw_ordinal_claimed(WINE_BEGIN_PAINT));
        assert!(raw_ordinal_claimed(WINE_REGISTER_WINDOW_MESSAGE));
        assert!(raw_ordinal_claimed(WINE_OPEN_CLIPBOARD));
        assert!(raw_ordinal_claimed(WINE_CLOSE_CLIPBOARD));
        assert!(raw_ordinal_claimed(WINE_GET_CLASS_INFO_EX));
        assert!(raw_ordinal_claimed(WINE_GET_CLASS_NAME));
        assert!(raw_ordinal_claimed(WINE_UNREGISTER_CLASS));
        assert!(!raw_ordinal_claimed(0x131b));
        assert!(!raw_ordinal_claimed(u64::MAX));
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
