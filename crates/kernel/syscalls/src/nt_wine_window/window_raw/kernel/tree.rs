//! Tree, point-search, enumeration and text ordinals.
use super::*;
use alloc::vec::Vec;
use ipc::win32_window::HwndListFilter;
use crate::nt_window as owner;

const UNICODE_STRING_LENGTH: u64 = 0;
const UNICODE_STRING_BUFFER: u64 = 8;
/// Win32 errors a refused SetParent reports.
const SET_PARENT_INVALID_WINDOW: u32 = 1400;
const SET_PARENT_INVALID_PARAMETER: u32 = 87;
/// Longest class or title string a search carries: a counted string's whole
/// length, so a long title is never compared by a prefix.
const MAX_SEARCH_UNITS: usize = u16::MAX as usize / 2;

/// Read one counted UTF-16 string. A record with no buffer is absent, which is
/// how the search calls express "any class" and "any title". # C: O(N_units)
fn unicode_string(address: u64) -> Option<Vec<u16>> {
    if address == 0 { return None; }
    let length = uaccess::get_user_u16(address + UNICODE_STRING_LENGTH).ok()?;
    let buffer = uaccess::get_user_u64(address + UNICODE_STRING_BUFFER).ok()?;
    let units = (length as usize / 2).min(MAX_SEARCH_UNITS);
    if buffer == 0 { return None; }
    let mut owned = Vec::new();
    owned.try_reserve_exact(units).ok()?;
    for index in 0..units { owned.push(uaccess::get_user_u16(buffer.checked_add(index as u64 * 2)?).ok()?); }
    Some(owned)
}

/// # C: O(window owner work plus bounded usercopy)
pub(super) fn route(ordinal: u64, args: &[u64]) -> Option<u64> {
    Some(match ordinal {
        GET_ANCESTOR => owner::ancestor_for_current(args[0], args[1] as u32),
        CHILD_WINDOW_FROM_POINT_EX => owner::child_from_point_for_current(args[0], args[1] as u32 as i32, args[2] as u32 as i32, args[3] as u32),
        REAL_CHILD_WINDOW_FROM_POINT => owner::child_from_point_for_current(args[0], args[1] as u32 as i32, args[2] as u32 as i32, real_child_flags()),
        WINDOW_FROM_POINT => owner::window_from_point_for_current(args[0] as u32 as i32, args[1] as u32 as i32).0,
        WINDOW_FROM_DC => owner::window_from_dc_for_current(args[0]),
        SET_PARENT => owner::set_parent_for_current(args[0], args[1]).unwrap_or_else(|error| {
            // An unknown window is an invalid handle; a refused move (the
            // desktop window, a cycle) an invalid parameter.
            owner::report_last_error(match error {
                ipc::win32_window::WindowError::NoSuchWindow | ipc::win32_window::WindowError::InvalidParent => SET_PARENT_INVALID_WINDOW,
                _ => SET_PARENT_INVALID_PARAMETER,
            });
            0
        }),
        FIND_WINDOW_EX => {
            // An empty class string is not the same as no class at all: it
            // names a class no window can have, so nothing matches.
            if args[2] != 0 && unicode_string(args[2]).is_none() { return Some(0); }
            let class = unicode_string(args[2]);
            let title = unicode_string(args[3]);
            let title = if args[3] != 0 && title.is_none() { Some(Vec::new()) } else { title };
            owner::find_window_for_current(args[0], args[1], class.as_deref(), title.as_deref())
        }
        INTERNAL_GET_WINDOW_TEXT => internal_text(args[0], args[1], args[2] as u32 as i32),
        BUILD_HWND_LIST => build_hwnd_list(args),
        BUILD_PROP_LIST => build_prop_list(args[0], args[1] as u32, args[2], args[3]),
        _ => return None,
    })
}

/// Copy one window's text into the caller's buffer, answering the units
/// written. The answer never counts the terminator. # C: O(N_windows + N_text)
fn internal_text(hwnd: u64, buffer: u64, count: i32) -> u64 {
    if count <= 0 || buffer == 0 { trace_text(hwnd, count, -1); return 0; }
    let mut text = Vec::new();
    if owner::internal_window_text_for_current(hwnd, &mut text).is_none() { trace_text(hwnd, count, -2); return 0; }
    trace_text(hwnd, count, text.len() as i64);
    let units = text.len().min(count as usize - 1);
    for index in 0..units {
        let Some(address) = buffer.checked_add(index as u64 * 2) else { return 0; };
        if !crate::nt_wine_window::user_write::put_user_u16(address, text[index]) { return 0; }
    }
    let Some(terminator) = buffer.checked_add(units as u64 * 2) else { return 0; };
    if !crate::nt_wine_window::user_write::put_user_u16(terminator, 0) { return 0; }
    units as u64
}

/// Report what one window answered for its own text. A control paints its
/// caption from this answer alone, so an empty answer and a refused lookup
/// are the difference between a blank button and a bug elsewhere; the two are
/// indistinguishable from the drawn result. Bounded: a paint asks once per
/// control and the first paints name the boundary just as well.
/// # C: O(1)
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
fn trace_text(hwnd: u64, count: i32, units: i64) {
    #[cfg(feature = "debug-wintrace")] {
        use core::sync::atomic::{AtomicU32, Ordering};
        const BUDGET: u32 = 48;
        static SPENT: AtomicU32 = AtomicU32::new(0);
        if SPENT.fetch_add(1, Ordering::Relaxed) >= BUDGET { return; }
        klog::write_raw(b"[WINDOWS-WINTEXT] hwnd="); klog::write_hex_u64(hwnd);
        klog::write_raw(b" room="); klog::write_hex_u64(count as i64 as u64);
        klog::write_raw(b" units="); klog::write_hex_u64(units as u64);
        klog::write_raw(b"\n");
    }
}

/// Fill one handle list. The list is terminated by the bottom-of-z-order
/// sentinel, so the reported size counts one entry more than the windows.
/// # C: O(N_windows² + N_list)
fn build_hwnd_list(args: &[u64]) -> u64 {
    let (Some(buffer), Some(size_out)) = (crate::nt_dispatch::stack_argument(6),
        crate::nt_dispatch::stack_argument(7)) else { return STATUS_INVALID_PARAMETER; };
    // The caller names a thread by NT client id; windows are keyed by its
    // kernel tid (`31f§4`). An unknown id names no live thread.
    let thread = crate::nt_window::client_ids::kernel_tid(u64::from(args[4] as u32));
    let capacity = args[5] as u32 as usize;
    let window = (args[1] != 0).then_some(args[1]);
    let filter = HwndListFilter {
        window: window.and_then(|hwnd| u32::try_from(hwnd).ok()).and_then(ipc::win32_window::WindowId::from_raw),
        children: args[2] != 0, thread };
    if args[1] != 0 && filter.window.is_none() { return STATUS_INVALID_PARAMETER; }
    // A named window or thread that does not exist is an invalid handle.
    let window_live = filter.window.is_none_or(|window| owner::window_is_live(u64::from(window.raw())));
    let thread_live = thread == 0 || (thread != crate::nt_window::client_ids::NO_THREAD && sched::registry::lookup(thread as u32).is_some());
    if let Some(status) = owner::hwnd_list_refusal(window_live, thread_live) { return status; }
    let found = owner::hwnd_list_for_current(filter);
    let needed = found.len() + 1;
    if uaccess::put_user_u32(size_out, needed as u32).is_err() { return STATUS_INVALID_PARAMETER; }
    if capacity == 0 || needed > capacity { return STATUS_BUFFER_TOO_SMALL; }
    for (index, window) in found.iter().enumerate() {
        let Some(address) = buffer.checked_add(index as u64 * 8) else { return STATUS_INVALID_PARAMETER; };
        if uaccess::put_user_u64(address, *window as u64).is_err() { return STATUS_INVALID_PARAMETER; }
    }
    let Some(terminator) = buffer.checked_add(found.len() as u64 * 8) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::put_user_u64(terminator, HWND_BOTTOM).is_err() { return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

/// The sentinel that terminates a handle list.
const HWND_BOTTOM: u64 = 1;

/// Fill one property list. A buffer too small still reports the true count.
/// # C: O(N_windows + N_properties)
fn build_prop_list(hwnd: u64, capacity: u32, buffer: u64, count_out: u64) -> u64 {
    if buffer == 0 || count_out == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(properties) = owner::property_list_for_current(hwnd) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::put_user_u32(count_out, properties.len() as u32).is_err() { return STATUS_INVALID_PARAMETER; }
    let writable = properties.len().min(capacity as usize);
    for (index, (data, atom, string)) in properties.iter().take(writable).enumerate() {
        let Some(entry) = buffer.checked_add(index as u64 * PROPERTY_ENTRY_BYTES) else { return STATUS_INVALID_PARAMETER; };
        if uaccess::put_user_u64(entry + PROPERTY_ENTRY_DATA, *data).is_err()
            || uaccess::put_user_u32(entry + PROPERTY_ENTRY_ATOM, *atom as u32).is_err()
            || uaccess::put_user_u32(entry + PROPERTY_ENTRY_STRING, *string as u32).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if properties.len() > capacity as usize { return STATUS_BUFFER_TOO_SMALL; }
    STATUS_SUCCESS
}
