//! The creator's startup fields, copied out of its normalized process
//! parameters before the child is built: every STARTUPINFO field, the debug
//! and console flags, and the DLL path, title, desktop, shell and runtime
//! information exactly as the creator's parameters hold them.
use alloc::{vec, vec::Vec};
use crate::nt_process_build::child::OwnedStartup;

const DEBUG_FLAGS_OFF: u64 = 0x0c;
const CONSOLE_FLAGS_OFF: u64 = 0x18;
const DLL_PATH_OFF: u64 = 0x50;
const WINDOW_OFF: u64 = 0x88;
const WINDOW_TITLE_OFF: u64 = 0xb0;
const DESKTOP_OFF: u64 = 0xc0;
const SHELL_INFO_OFF: u64 = 0xd0;
const RUNTIME_INFO_OFF: u64 = 0xe0;

/// Copy one parameter-block counted string's bytes; zero length is empty
/// whatever its buffer. # C: O(length)
fn counted_bytes(params: u64, field: u64) -> Option<Vec<u8>> {
    let mut length = [0u8; 2];
    uaccess::copy_from_user(&mut length, params.checked_add(field)?).ok()?;
    let length = u16::from_le_bytes(length) as usize;
    if length == 0 { return Some(Vec::new()); }
    let buffer = uaccess::get_user_u64(params.checked_add(field + 8)?).ok()?;
    let mut bytes = vec![0u8; length];
    uaccess::copy_from_user(&mut bytes, buffer).ok()?;
    Some(bytes)
}

fn counted_units(params: u64, field: u64) -> Option<Vec<u16>> {
    Some(counted_bytes(params, field)?.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect())
}

/// The startup state `params` names. # C: O(string bytes); # Sleeps: yes (user copy)
pub(super) fn read(params: u64) -> Option<OwnedStartup> {
    let u32_at = |field: u64| -> Option<u32> {
        let mut bytes = [0u8; 4];
        uaccess::copy_from_user(&mut bytes, params.checked_add(field)?).ok()?;
        Some(u32::from_le_bytes(bytes))
    };
    let mut window = [0u32; elf_load::process_env::PARAM_WINDOW_FIELDS];
    for (index, slot) in window.iter_mut().enumerate() { *slot = u32_at(WINDOW_OFF + index as u64 * 4)?; }
    Some(OwnedStartup { debug_flags: u32_at(DEBUG_FLAGS_OFF)?, console_flags: u32_at(CONSOLE_FLAGS_OFF)?, window,
        dll_path: counted_units(params, DLL_PATH_OFF)?, title: counted_units(params, WINDOW_TITLE_OFF)?,
        desktop: counted_units(params, DESKTOP_OFF)?, shell_info: counted_units(params, SHELL_INFO_OFF)?,
        runtime_info: counted_bytes(params, RUNTIME_INFO_OFF)? })
}
