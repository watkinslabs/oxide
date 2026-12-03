// The default procedure's window-text messages. The window record keeps wide
// text; an ANSI caller's string converts through the one code-page owner
// (`ipc::win32_window::def_proc::text`) before it is stored, and back when it
// is read, so the record and the desktop's window name never hold the bytes
// of an ANSI string taken as wide units.
use super::*;
use ipc::win32_window::def_proc::text::{self, TextArgument};

/// Characters read before a string without a terminator is refused.
const MAX_TEXT_CHARS: usize = u16::MAX as usize + 1;

/// Read a terminated caller string of the caller's kind, without its
/// terminator. # C: O(string) usercopy
pub(in crate::nt_window) fn read_caller_text(address: u64, ansi: bool) -> Option<Vec<u16>> {
    let width = if ansi { 1 } else { 2 };
    let mut raw = Vec::new();
    for index in 0..MAX_TEXT_CHARS {
        let mut unit = [0u8; 2];
        let at = address.checked_add((index * width) as u64)?;
        uaccess::copy_from_user(&mut unit[..width], at).ok()?;
        if unit[..width].iter().all(|byte| *byte == 0) { return Some(text::caller_text(&raw, ansi)); }
        raw.extend_from_slice(&unit[..width]);
    }
    None
}

/// WM_SETTEXT: store the text and hand the desktop the new window name.
/// # C: O(N_windows + text) + ACK; # Sleeps: yes
pub(super) fn set(hwnd: u64, lparam: i64, ansi: bool) -> u64 {
    let value = match text::set_text_argument(lparam) {
        TextArgument::Resource => return 0,
        TextArgument::Clear => Vec::new(),
        TextArgument::String(address) => match read_caller_text(address, ansi) { Some(value) => value, None => return 0 },
    };
    if set_window_text_for_current(hwnd, &value).is_err() { return 0; }
    bridge::publish_title_current(hwnd).is_ok() as u64
}

/// WM_GETTEXT into the caller's buffer of `capacity` characters.
/// # C: O(N_windows + text) usercopy
pub(super) fn get(hwnd: u64, capacity: u64, buffer: i64, ansi: bool) -> u64 {
    let mut value = Vec::new();
    if internal_window_text_for_current(hwnd, &mut value).is_none() { return 0; }
    let Some((bytes, count)) = text::get_text_reply(&value, capacity, ansi) else { return 0; };
    if uaccess::copy_to_user(buffer as u64, &bytes).is_err() { return 0; }
    count
}

/// WM_GETTEXTLENGTH in characters of the caller's kind. # C: O(N_windows + text)
pub(super) fn length(hwnd: u64, ansi: bool) -> u64 {
    let mut value = Vec::new();
    if internal_window_text_for_current(hwnd, &mut value).is_none() { return 0; }
    text::text_length(&value, ansi)
}
