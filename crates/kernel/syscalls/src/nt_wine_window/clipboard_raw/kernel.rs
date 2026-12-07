//! Clipboard ordinal wiring: usercopy and encoding only.
use super::*;
use alloc::vec::Vec;
use crate::nt_window as owner;

const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
/// A format query that walks off the end answers zero, not an error.
const NO_PRIORITY_MATCH: i64 = -1;

fn win_bool(value: bool) -> u64 { value as u64 }

/// # C: O(clipboard owner work plus bounded usercopy)
pub(crate) fn route(ordinal: u64, args: &[u64]) -> Option<u64> {
    if !claims(ordinal) { return None; }
    Some(match ordinal {
        ADD_FORMAT_LISTENER => win_bool(owner::clipboard_listener(args[0], true)),
        REMOVE_FORMAT_LISTENER => win_bool(owner::clipboard_listener(args[0], false)),
        CHANGE_CLIPBOARD_CHAIN => win_bool(owner::clipboard_change_chain(args[0], args[1])),
        COUNT_FORMATS => owner::clipboard_format_count(),
        EMPTY_CLIPBOARD => win_bool(owner::empty_clipboard_for_current()),
        ENUM_FORMATS => u64::from(owner::clipboard_enum_format(args[0] as u32)),
        GET_OWNER => owner::clipboard_owner(),
        GET_OPEN_WINDOW => owner::clipboard_open_window(),
        GET_VIEWER => owner::clipboard_viewer(),
        GET_SEQUENCE_NUMBER => owner::clipboard_sequence(),
        SET_VIEWER => owner::clipboard_set_viewer(args[0]),
        IS_FORMAT_AVAILABLE => win_bool(owner::clipboard_format_available(args[0] as u32)),
        GET_PRIORITY_FORMAT => priority(args[0], args[1] as u32 as i32) as u64,
        GET_UPDATED_FORMATS => updated(args[0], args[1] as u32, args[2]),
        GET_FORMAT_NAME => crate::nt_wine_window::atom_raw::kernel::atom_name(args[0] as u32 as u16,
            crate::nt_wine_window::atom_raw::format_name_target(args[1], args[2] as u32 as i32)),
        SET_DATA => set_data(args[0] as u32, args[1], args[2]),
        GET_DATA => get_data(args[0] as u32, args[1]),
        _ => STATUS_INVALID_PARAMETER,
    })
}

fn priority(list: u64, count: i32) -> i64 {
    if let Some(answer) = priority_precheck(owner::clipboard_format_count() == 0, count, list) { return answer; }
    let count = (count as usize).min(MAX_PRIORITY_FORMATS);
    let mut formats = Vec::new();
    if formats.try_reserve_exact(count).is_err() { return NO_PRIORITY_MATCH; }
    for index in 0..count {
        let Some(address) = list.checked_add(index as u64 * 4) else { return NO_PRIORITY_MATCH; };
        let Ok(format) = uaccess::get_user_u32(address) else { return NO_PRIORITY_MATCH; };
        formats.push(format);
    }
    i64::from(owner::clipboard_priority_format(&formats))
}

fn updated(buffer: u64, size: u32, out_size: u64) -> u64 {
    let formats = owner::clipboard_format_ids();
    if let Err(error) = updated_formats(out_size, buffer, size, formats.len()) {
        if out_size != 0 { let _ = uaccess::put_user_u32(out_size, formats.len() as u32); }
        owner::report_last_error(error);
        return win_bool(false);
    }
    if uaccess::put_user_u32(out_size, formats.len() as u32).is_err() { owner::report_last_error(ERROR_NOACCESS); return win_bool(false); }
    for (index, format) in formats.iter().enumerate() {
        let Some(address) = buffer.checked_add(index as u64 * 4) else { return win_bool(false); };
        if uaccess::put_user_u32(address, *format).is_err() { owner::report_last_error(ERROR_NOACCESS); return win_bool(false); }
    }
    win_bool(true)
}

fn set_data(format: u32, handle: u64, params: u64) -> u64 {
    if params == 0 { return STATUS_INVALID_PARAMETER; }
    let Ok(data) = uaccess::get_user_u64(params + SET_PARAMS_DATA) else { return STATUS_INVALID_PARAMETER; };
    let Ok(size) = uaccess::get_user_u64(params + SET_PARAMS_SIZE) else { return STATUS_INVALID_PARAMETER; };
    let Ok(cache_only) = uaccess::get_user_u32(params + SET_PARAMS_CACHE_ONLY) else { return STATUS_INVALID_PARAMETER; };
    if cache_only != 0 {
        let Ok(seqno) = uaccess::get_user_u32(params + SET_PARAMS_SEQNO) else { return STATUS_INVALID_PARAMETER; };
        return match owner::clipboard_set_data(format, handle, None, Some(seqno)) { Ok(()) => STATUS_SUCCESS, Err(_) => STATUS_UNSUCCESSFUL };
    }
    if size > MAX_FORMAT_BYTES { return STATUS_INVALID_PARAMETER; }
    // No bytes, or a zero-length block, offers the format for delayed rendering.
    let bytes = if data == 0 || size == 0 { None } else {
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(size as usize).is_err() { return STATUS_NO_MEMORY; }
        bytes.resize(size as usize, 0);
        if uaccess::copy_from_user(&mut bytes, data).is_err() { return STATUS_INVALID_PARAMETER; }
        Some(bytes)
    };
    match owner::clipboard_set_data(format, handle, bytes.as_deref(), None) {
        Ok(()) => STATUS_SUCCESS,
        Err(error) => set_status(error),
    }
}

fn get_data(format: u32, params: u64) -> u64 {
    if params == 0 { return 0; }
    let Ok(data) = uaccess::get_user_u64(params + GET_PARAMS_DATA) else { return 0; };
    let Ok(capacity) = uaccess::get_user_u64(params + GET_PARAMS_SIZE) else { return 0; };
    let Ok(data_only) = uaccess::get_user_u32(params + GET_PARAMS_DATA_ONLY) else { return 0; };
    // A buffer the caller did not supply holds nothing.
    let capacity = if data == 0 { 0 } else { capacity };
    let mut bytes = Vec::new();
    let (outcome, size) = owner::clipboard_read(format, data_only != 0, capacity, &mut bytes);
    let reply = get_params_reply(outcome, size, data);
    if reply.copy && uaccess::copy_to_user(data, &bytes).is_err() { owner::report_last_error(ERROR_NOACCESS); return 0; }
    let _ = uaccess::put_user_u64(params + GET_PARAMS_SIZE, reply.size);
    if let Some(data_size) = reply.data_size { let _ = uaccess::put_user_u64(params + GET_PARAMS_DATA_SIZE, data_size); }
    if let Some(seqno) = reply.seqno { let _ = uaccess::put_user_u32(params + GET_PARAMS_SEQNO, seqno); }
    if let Some(error) = reply.last_error { owner::report_last_error(error); }
    reply.ret
}
