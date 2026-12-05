//! Key services beside open, create, query and set: rename, write-time set,
//! multiple-value query and the transacted forms.

use super::*;

const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
const KEY_WRITE: u32 = 0x0002_0006;
/// `KeyWriteTimeInformation`: a `LARGE_INTEGER` last-write time.
const KEY_WRITE_TIME_INFORMATION: usize = 0;
const WRITE_TIME_BYTES: usize = 8;
/// x64 `KEY_VALUE_ENTRY`: name pointer, data length, data offset, type.
const VALUE_ENTRY_BYTES: u64 = 24;

/// `NtRenameKey(key, name)`: the name is one key element; the handle needs
/// `KEY_WRITE`; a sibling already named so refuses (`STATUS_CANNOT_DELETE`).
/// # C: O(N_subtree)
pub(super) fn rename_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    if call.args.a1 == 0 { return STATUS_ACCESS_VIOLATION; }
    let Some(units) = read_unicode_units(call.args.a1) else { return STATUS_INVALID_PARAMETER; };
    if units.is_empty() { return STATUS_INVALID_PARAMETER; }
    let key = match remote_key_checked(&current, call.args.a0 as u32, KEY_WRITE) { Ok(key) => key, Err(status) => return status };
    let Ok(name) = String::from_utf16(&units) else { return STATUS_INVALID_PARAMETER; };
    match transact_key(&key, &frame_rename(key.remote(), &name)) {
        Some(Reply::Success) => { notify_registry_key(); STATUS_SUCCESS }
        Some(reply) => reply_status(reply),
        None => STATUS_UNSUCCESSFUL,
    }
}

/// `NtSetInformationKey(key, class, info, length)`: the write time is set
/// through a handle holding `KEY_SET_VALUE`; the flag classes change no
/// state the registry keeps, and are accepted as the object server accepts
/// them. # C: O(1)
pub(super) fn set_information_key(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let class = crate::nt_ulong::ulong(call.args.a1);
    if class != KEY_WRITE_TIME_INFORMATION { return STATUS_SUCCESS; }
    if crate::nt_ulong::ulong(call.args.a3) != WRITE_TIME_BYTES { return STATUS_INFO_LENGTH_MISMATCH; }
    let Ok(time) = uaccess::get_user_u64(call.args.a2) else { return STATUS_ACCESS_VIOLATION; };
    let key = match remote_key_checked(&current, call.args.a0 as u32, KEY_SET_VALUE) { Ok(key) => key, Err(status) => return status };
    match transact_key(&key, &frame_set_write_time(key.remote(), time)) { Some(Reply::Success) => STATUS_SUCCESS, Some(reply) => reply_status(reply), None => STATUS_UNSUCCESSFUL }
}

/// `NtQueryMultipleValueKey(key, entries, count, buffer, length, required)`:
/// each entry's value data lands in the buffer back to back, and the entry
/// records its length, offset and type. A buffer too short for all of them
/// gets none and `STATUS_BUFFER_OVERFLOW`, with the length it needs.
/// # C: O(values + data)
pub(super) fn query_multiple_values(call: NtCall) -> u64 {
    let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !current.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let (entries, count, buffer, length_at) = (call.args.a1, crate::nt_ulong::ulong(call.args.a2) as u64, call.args.a3, call.args.a4);
    let required_at = crate::nt_dispatch::stack_argument(5).unwrap_or(0);
    if length_at == 0 { return STATUS_ACCESS_VIOLATION; }
    let Ok(length) = uaccess::get_user_u32(length_at) else { return STATUS_ACCESS_VIOLATION; };
    let key = match remote_key_checked(&current, call.args.a0 as u32, KEY_QUERY_VALUE) { Ok(key) => key, Err(status) => return status };
    let mut found = Vec::new();
    let mut total = 0usize;
    for index in 0..count {
        let Some(entry) = entries.checked_add(index * VALUE_ENTRY_BYTES) else { return STATUS_ACCESS_VIOLATION; };
        let Ok(name_at) = uaccess::get_user_u64(entry) else { return STATUS_ACCESS_VIOLATION; };
        let Some(Ok(name)) = read_unicode_units(name_at).map(|units| String::from_utf16(&units)) else { return STATUS_INVALID_PARAMETER; };
        let (kind, data) = match transact_key(&key, &frame_query(key.remote(), &name)) {
            Some(Reply::Value { kind, data }) => (kind, data),
            Some(reply) => return reply_status(reply),
            None => return STATUS_UNSUCCESSFUL,
        };
        let size = data.len();
        found.push((entry, total, kind, data));
        total += size;
    }
    let Ok(total32) = u32::try_from(total) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::put_user_u32(length_at, total32).is_err() { return STATUS_ACCESS_VIOLATION; }
    if required_at != 0 && uaccess::put_user_u32(required_at, total32).is_err() { return STATUS_ACCESS_VIOLATION; }
    if total > length as usize { return STATUS_BUFFER_OVERFLOW; }
    for (entry, offset, kind, data) in found {
        if !data.is_empty() && uaccess::copy_to_user(buffer + offset as u64, &data).is_err() { return STATUS_ACCESS_VIOLATION; }
        let mut record = [0u8; 12];
        record[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
        record[4..8].copy_from_slice(&(offset as u32).to_le_bytes());
        record[8..12].copy_from_slice(&kind.to_le_bytes());
        if uaccess::copy_to_user(entry + 8, &record).is_err() { return STATUS_ACCESS_VIOLATION; }
    }
    STATUS_SUCCESS
}

/// `NtOpenKeyTransacted(Ex)`: the transaction is not a separate view of the
/// registry; the open is the plain open, as the object server serves it.
/// # C: one registry exchange
pub(super) fn open_key_transacted(call: NtCall) -> u64 {
    let mut call = call;
    if call.service == NtService::NtOpenKeyTransacted { call.args.a3 = 0; }
    call.service = NtService::NtOpenKeyEx;
    open_key(call)
}

/// `NtCreateKeyTransacted`: the object server has no transacted create and
/// refuses it. # C: O(1)
pub(super) fn create_key_transacted(call: NtCall) -> u64 {
    let _ = call;
    STATUS_NOT_IMPLEMENTED
}
