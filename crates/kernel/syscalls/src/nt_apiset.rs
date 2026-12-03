//! Process API-set namespace query boundary for the Windows personality:
//! copy the `UNICODE_STRING`, ask the process namespace owner
//! (`pe::apiset::presence` over the catalog's schema), store both answers.

#![cfg(target_os = "oxide-kernel")]

use alloc::{vec, vec::Vec};
use syscall::nt::{NtCall, NtService};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const UNICODE_STRING_BYTES: usize = 16;
const UNICODE_STRING_BUFFER_OFFSET: usize = 8;

/// Report whether a name belongs to the process API-set schema.
/// # C: O(name length + log N_contracts) plus bounded user copies
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service != NtService::ApiSetQueryApiSetPresenceEx { return None; }
    if call.args.a0 == 0 || call.args.a1 == 0 || call.args.a2 == 0 { return Some(STATUS_INVALID_PARAMETER); }
    let mut descriptor = [0u8; UNICODE_STRING_BYTES];
    if uaccess::copy_from_user(&mut descriptor, call.args.a0).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    let length = u16::from_le_bytes([descriptor[0], descriptor[1]]) as usize & !1;
    let buffer = u64::from_le_bytes(descriptor[UNICODE_STRING_BUFFER_OFFSET..UNICODE_STRING_BYTES].try_into().unwrap_or([0; 8]));
    let mut wide = vec![0u8; length];
    if length != 0 && (buffer == 0 || uaccess::copy_from_user(&mut wide, buffer).is_err()) { return Some(STATUS_INVALID_PARAMETER); }
    let units: Vec<u16> = wide.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let Some(task) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !task.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let catalog = task.thread_group.nt_module_catalog();
    let map = catalog.as_deref().and_then(pe::catalog::ModuleCatalog::api_set);
    let Ok((in_schema, present)) = pe::apiset::presence(map.as_ref(), &units) else { return Some(STATUS_INVALID_PARAMETER); };
    if uaccess::copy_to_user(call.args.a1, &[in_schema as u8]).is_err() || uaccess::copy_to_user(call.args.a2, &[present as u8]).is_err() {
        return Some(STATUS_INVALID_PARAMETER);
    }
    Some(STATUS_SUCCESS)
}
