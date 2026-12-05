//! Key security (`31ac§3`): a create's caller descriptor, and the query and
//! set `nt_object_security` routes to the registry owner that holds each
//! key's descriptor.

use super::*;
use crate::nt_descriptor_capture::capture;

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

/// A key's descriptor parts `info` names, read from the registry owner
/// through `handle` (which must carry the query rights). # C: one registry exchange
pub(crate) fn key_query(current: &sched::Task, handle: u32, info: u32) -> Result<Vec<u8>, u64> {
    let key = remote_key_checked(current, handle, ntsec::access::query_rights(info))?;
    match transact_key(&key, &frame_query_security(key.remote(), info)) { Some(Reply::Bytes(bytes)) => Ok(bytes), Some(reply) => Err(reply_status(reply)), None => Err(STATUS_UNSUCCESSFUL) }
}

/// Store `descriptor`'s parts `info` names on a key through `handle`
/// (which must carry the set rights). # C: one registry exchange
pub(crate) fn key_set(current: &sched::Task, handle: u32, info: u32, descriptor: &[u8]) -> u64 {
    let key = match remote_key_checked(current, handle, ntsec::access::set_rights(info)) { Ok(key) => key, Err(status) => return status };
    match transact_key(&key, &frame_set_security(key.remote(), info, descriptor)) { Some(Reply::Success) => STATUS_SUCCESS, Some(reply) => reply_status(reply), None => STATUS_UNSUCCESSFUL }
}
