//! Creator-supplied startup state a child's process parameters carry: the
//! STARTUPINFO window fields, debug and console flags, and the DLL path,
//! window title, desktop, shell and runtime information strings. The child
//! reads back exactly what its creator's parameters held; an empty string
//! stays empty (it is not replaced by the image path).
use alloc::vec::Vec;
use pe::Error;
use super::layout::*;

/// Creator parameter fields copied into the child's parameter block.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct NtStartupInfo<'a> {
    pub debug_flags: u32,
    pub console_flags: u32,
    /// `dwX` through `wShowWindow`, in parameter-block order.
    pub window: [u32; PARAM_WINDOW_FIELDS],
    /// UTF-16 code units, no terminator. An empty DLL path stays absent.
    pub dll_path: &'a [u16],
    pub title: &'a [u16],
    pub desktop: &'a [u16],
    pub shell_info: &'a [u16],
    /// Opaque bytes (the C runtime's inherited-descriptor table); an empty
    /// record stays absent.
    pub runtime_info: &'a [u8],
}

/// Bytes the startup strings occupy past the fixed block, page rounded.
/// # C: O(1)
pub(super) fn extent(startup: Option<&NtStartupInfo<'_>>) -> Result<usize, Error> {
    let Some(s) = startup else { return Ok(0) };
    let mut total = 0usize;
    for units in [s.dll_path, s.title, s.desktop, s.shell_info] {
        let len = units.len() * WCHAR_BYTES;
        if len > MAX_PARAM_STRING_BYTES { return Err(Error::Einval); }
        total += slot_bytes(len);
    }
    if s.runtime_info.len() > MAX_RUNTIME_INFO_BYTES { return Err(Error::Einval); }
    total += slot_bytes(s.runtime_info.len());
    Ok(total.div_ceil(STARTUP_PAGE) * STARTUP_PAGE)
}

/// Bytes one string's slot takes: its value, a WCHAR terminator, even aligned.
fn slot_bytes(len: usize) -> usize { (len + WCHAR_BYTES + 1) & !1 }

/// Publish `startup` in the parameter block at `block[PARAM_OFF..]`, its
/// strings at `block[STARTUP_STR_OFF..]` addressed from `base`.
/// # C: O(string bytes)
pub(super) fn write(block: &mut [u8], base: u64, s: &NtStartupInfo<'_>) {
    put_u32(block, PARAM_OFF + PARAM_DEBUG_FLAGS_OFF, s.debug_flags);
    put_u32(block, PARAM_OFF + PARAM_CONSOLE_FLAGS_OFF, s.console_flags);
    for (index, value) in s.window.iter().enumerate() {
        put_u32(block, PARAM_OFF + PARAM_WINDOW_OFF + index * 4, *value);
    }
    let mut at = STARTUP_STR_OFF;
    let mut place = |block: &mut [u8], field: usize, bytes: Vec<u8>, max: usize| {
        let len = bytes.len();
        block[at..at + len].copy_from_slice(&bytes);
        put_u16(block, PARAM_OFF + field, len as u16);
        put_u16(block, PARAM_OFF + field + 2, max as u16);
        put_u64(block, PARAM_OFF + field + 8, base + at as u64);
        at += slot_bytes(len);
    };
    let units = |v: &[u16]| v.iter().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
    if !s.dll_path.is_empty() { place(block, PARAM_DLL_PATH_OFF, units(s.dll_path), s.dll_path.len() * WCHAR_BYTES + WCHAR_BYTES); }
    place(block, PARAM_WINDOW_TITLE_OFF, units(s.title), s.title.len() * WCHAR_BYTES + WCHAR_BYTES);
    place(block, PARAM_DESKTOP_OFF, units(s.desktop), s.desktop.len() * WCHAR_BYTES + WCHAR_BYTES);
    place(block, PARAM_SHELL_INFO_OFF, units(s.shell_info), s.shell_info.len() * WCHAR_BYTES + WCHAR_BYTES);
    // Runtime information is not a string: its maximum is its own length.
    if !s.runtime_info.is_empty() { place(block, PARAM_RUNTIME_INFO_OFF, s.runtime_info.to_vec(), s.runtime_info.len()); }
}

fn put_u16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
fn put_u32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
fn put_u64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

#[cfg(test)]
#[path = "tests/startup.rs"]
mod tests;
