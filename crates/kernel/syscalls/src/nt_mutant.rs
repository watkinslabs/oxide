//! Native NT mutant adapters; unnamed mutants provide Wine mutex semantics.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtObjectCall};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const STATUS_MUTANT_NOT_OWNED: u64 = 0xc000_0046;
use crate::nt_access::{MUTANT, MUTANT_QUERY_STATE};

/// Dispatch named/unnamed mutant creation and release; wait ownership remains in the
/// canonical scheduler-backed object and is shared with wait-any/wait-all.
/// # C: O(1)
pub fn dispatch(call: NtCall) -> Option<u64> {
    let object = match syscall::nt::decode_object(call) {
        Ok(object @ (NtObjectCall::CreateMutant { .. } | NtObjectCall::ReleaseMutant { .. } | NtObjectCall::QueryMutant { .. })) => object,
        _ => return None,
    };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let table = cur.thread_group.nt_handles();
    Some(match object {
        NtObjectCall::CreateMutant { handle, desired_access, attributes, .. } => {
            // Initial ownership is a one-byte BOOLEAN: any nonzero value is
            // true, and no value of it is a caller error.
            let Some(desired_access) = MUTANT.grant(desired_access) else { return Some(STATUS_INVALID_PARAMETER); };
            let owner = if crate::nt_obj_sig::boolean(call.args.a3) { Some(cur.tid as u64) } else { None };
            crate::nt_named_object::create(&table, attributes, handle.as_u64(), table.new_mutant(owner), desired_access)
        }
        NtObjectCall::ReleaseMutant { handle, previous } => {
            // A release names no right: ownership, not the handle's mask, is
            // what a release is checked against.
            let native = sched::nt_object::NtHandle::from_raw(handle);
            let Some(object) = table.get(native, 0) else {
                return Some(if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE });
            };
            if object.kind() != sched::nt_object::NtObjectType::Mutant { return Some(STATUS_INVALID_HANDLE); }
            let Some(mutant) = object.mutant() else { return Some(STATUS_INVALID_HANDLE); };
            // A release by a thread that does not own the mutant fails with
            // STATUS_MUTANT_NOT_OWNED and still reports the current count.
            let (status, old) = match mutant.release(cur.tid as u64) {
                Ok(old) => (STATUS_SUCCESS, old),
                Err(()) => (STATUS_MUTANT_NOT_OWNED, mutant.current_count()),
            };
            if let Some(previous) = previous {
                if uaccess::put_user_u32(previous.as_u64(), old as u32).is_err() { return Some(STATUS_INVALID_PARAMETER); }
            }
            status
        }
        NtObjectCall::QueryMutant { handle, class, info, length, return_length } => {
            if class != 0 { return Some(STATUS_INVALID_INFO_CLASS); }
            if length != 8 { return Some(STATUS_INFO_LENGTH_MISMATCH); }
            let native = sched::nt_object::NtHandle::from_raw(handle);
            let Some(object) = table.get(native, MUTANT_QUERY_STATE) else {
                return Some(if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE });
            };
            if object.kind() != sched::nt_object::NtObjectType::Mutant { return Some(STATUS_INVALID_HANDLE); }
            let Some(mutant) = object.mutant() else { return Some(STATUS_INVALID_HANDLE); };
            let (count, owned, abandoned) = mutant.basic_info(cur.tid as u64);
            let mut bytes = [0u8; 8]; bytes[..4].copy_from_slice(&count.to_ne_bytes()); bytes[4] = owned as u8; bytes[5] = abandoned as u8;
            if uaccess::copy_to_user(info.as_u64(), &bytes).is_err() { return Some(STATUS_INVALID_PARAMETER); }
            if let Some(return_length) = return_length { if uaccess::put_user_u32(return_length.as_u64(), 8).is_err() { return Some(STATUS_INVALID_PARAMETER); } }
            STATUS_SUCCESS
        }
        _ => return None,
    })
}
