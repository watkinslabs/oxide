//! Key security through the NT object services (`31ac§3`): a create's
//! caller descriptor, and `NtQuerySecurityObject`/`NtSetSecurityObject` on
//! key handles, all answered by the registry owner that holds each key's
//! descriptor.

use super::*;
use crate::nt_descriptor_capture::capture;

const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
/// Offset of `SecurityDescriptor` in a 64-bit `OBJECT_ATTRIBUTES`.
const ATTRIBUTES_DESCRIPTOR: u64 = 32;

/// The self-relative descriptor `OBJECT_ATTRIBUTES` names at `attributes`,
/// or none. # C: O(descriptor) user copies
pub(super) fn object_attributes_descriptor(attributes: u64) -> Result<Vec<u8>, u64> {
    let address = attributes.checked_add(ATTRIBUTES_DESCRIPTOR).ok_or(STATUS_ACCESS_VIOLATION)?;
    let pointer = uaccess::get_user_u64(address).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    if pointer == 0 { return Ok(Vec::new()); }
    capture(pointer)
}

/// Answer a query or set of security on a key handle; `None` when the call
/// is neither or the handle names no key, so the generic object owner
/// answers it. # C: one registry exchange
pub(super) fn object_security(call: NtCall) -> Option<u64> {
    if !matches!(call.service, NtService::QuerySecurityObject | NtService::SetSecurityObject) { return None; }
    let current = sched::live::current()?;
    let decoded = syscall::nt::decode_object(call).ok()?;
    let handle = match decoded { syscall::nt::NtObjectCall::QuerySecurity { handle, .. } | syscall::nt::NtObjectCall::SetSecurity { handle, .. } => handle, _ => return None };
    let table = current.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(handle);
    if table.get(native, 0)?.kind() != sched::nt_object::NtObjectType::Key { return None; }
    Some(match decoded {
        syscall::nt::NtObjectCall::QuerySecurity { security_information, descriptor, length, return_length, .. } => {
            let key = match remote_key_checked(&current, handle, ntsec::access::query_rights(security_information)) { Ok(key) => key, Err(status) => return Some(status) };
            let bytes = match transact_key(&key, &frame_query_security(key.remote(), security_information)) { Some(Reply::Bytes(bytes)) => bytes, Some(reply) => return Some(reply_status(reply)), None => return Some(STATUS_UNSUCCESSFUL) };
            let required = bytes.len() as u32;
            if let Some(out) = return_length { if uaccess::put_user_u32(out.as_u64(), required).is_err() { return Some(STATUS_ACCESS_VIOLATION); } }
            if length < required { return Some(STATUS_BUFFER_TOO_SMALL); }
            if uaccess::copy_to_user(descriptor.as_u64(), &bytes).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
            STATUS_SUCCESS
        }
        syscall::nt::NtObjectCall::SetSecurity { security_information, descriptor, .. } => {
            let key = match remote_key_checked(&current, handle, ntsec::access::set_rights(security_information)) { Ok(key) => key, Err(status) => return Some(status) };
            let bytes = match capture(descriptor.as_u64()) { Ok(bytes) => bytes, Err(status) => return Some(status) };
            match transact_key(&key, &frame_set_security(key.remote(), security_information, &bytes)) { Some(Reply::Success) => STATUS_SUCCESS, Some(reply) => reply_status(reply), None => STATUS_UNSUCCESSFUL }
        }
        _ => return None,
    })
}
