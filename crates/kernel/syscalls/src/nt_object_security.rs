//! `NtQuerySecurityObject` and `NtSetSecurityObject` for every object type.
//!
//! One owner answers both services: a key's descriptor is the registry
//! owner's, a file's is its inode's mode, and every other object's is the
//! cell of its identity (`sched::nt_object::SecurityCell`). A query needs
//! `READ_CONTROL` (and `ACCESS_SYSTEM_SECURITY` for the SACL); a set needs
//! the rights `ntsec::access::set_rights` names. Answers and defaults are
//! decided in `nt_object_security_policy`.

#![cfg(target_os = "oxide-kernel")]

use alloc::sync::Arc;
use sched::nt_object::{NtHandle, NtObject, NtObjectType};
use syscall::nt::{NtCall, NtObjectCall, NtService};
use crate::nt_object_security_policy as policy;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
const STATUS_INVALID_SECURITY_DESCR: u64 = 0xc000_0079;
const CURRENT_PROCESS: u32 = 0xffff_ffff;
const CURRENT_THREAD: u32 = 0xffff_fffe;

/// Answer either service; `None` for every other call. # C: O(descriptor)
pub fn dispatch(call: NtCall) -> Option<u64> {
    if !matches!(call.service, NtService::QuerySecurityObject | NtService::SetSecurityObject) { return None; }
    let cur = sched::live::current()?;
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    Some(match syscall::nt::decode_object(call) {
        Ok(NtObjectCall::QuerySecurity { handle, security_information, descriptor, length, return_length }) =>
            query(cur, handle, security_information, descriptor.as_u64(), length, return_length.map(|ptr| ptr.as_u64())),
        Ok(NtObjectCall::SetSecurity { handle, security_information, descriptor }) => set(cur, handle, security_information, descriptor.as_u64()),
        _ => STATUS_ACCESS_VIOLATION,
    })
}

/// The object a handle names with `access`: the caller's own process and
/// thread values and own-token values carry every right. # C: O(1)
pub(crate) fn resolve(cur: &sched::Task, raw: u32, access: u32) -> Result<Arc<NtObject>, u64> {
    if let Some(which) = crate::nt_token_pseudo::own(u64::from(raw)) { return crate::nt_token::own_token_object(cur, which); }
    match raw {
        CURRENT_PROCESS => cur.thread_group.leader_task().map(|leader| sched::nt_object::process_object(&leader)).ok_or(STATUS_INVALID_HANDLE),
        CURRENT_THREAD => sched::registry::lookup(cur.tid).map(|task| sched::nt_object::thread_object(&task)).ok_or(STATUS_INVALID_HANDLE),
        _ => cur.thread_group.nt_handles().get_checked(NtHandle::from_raw(raw), None, access).map_err(|error| u64::from(error.status())),
    }
}

/// The descriptor an object reports. # C: O(descriptor)
pub(crate) fn descriptor_of(cur: &sched::Task, object: &NtObject) -> Option<ntsec::Descriptor> {
    if let Some(file) = object.file().filter(|_| object.kind() == NtObjectType::File) {
        let stat = file.inode().getattr(&vfs::idmap::Idmap::identity());
        let group = sched::nt_object::process_token(cur).subject().primary_group;
        return Some(policy::file_descriptor(stat.mode as u32, stat.uid, &group));
    }
    let stored = object.security().and_then(|cell| cell.get()).map(|sd| (*sd).clone());
    if stored.is_none() && object.kind() == NtObjectType::Process { return Some(policy::process_default()); }
    stored
}

fn query(cur: &sched::Task, raw: u32, info: u32, out: u64, length: u32, return_length: Option<u64>) -> u64 {
    let bytes = match key_or(cur, raw, ntsec::access::query_rights(info),
        |handle| crate::nt_registry::security::key_query(cur, handle, info),
        |object| { pipe_connected(&object)?; Ok(policy::answer(descriptor_of(cur, &object).as_ref(), info)) }) {
        Ok(bytes) => bytes, Err(status) => return status,
    };
    let required = bytes.len() as u32;
    if let Some(at) = return_length { if uaccess::put_user_u32(at, required).is_err() { return STATUS_ACCESS_VIOLATION; } }
    if length < required { return STATUS_BUFFER_TOO_SMALL; }
    if uaccess::copy_to_user(out, &bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}

fn set(cur: &sched::Task, raw: u32, info: u32, descriptor: u64) -> u64 {
    if descriptor == 0 { return STATUS_ACCESS_VIOLATION; }
    let bytes = match crate::nt_descriptor_capture::capture(descriptor) { Ok(bytes) => bytes, Err(status) => return status };
    let Some(captured) = ntsec::Descriptor::decode(&bytes) else { return STATUS_INVALID_SECURITY_DESCR; };
    let Ok(incoming) = policy::set_incoming(captured, info) else { return STATUS_INVALID_SECURITY_DESCR; };
    let result = key_or(cur, raw, ntsec::access::set_rights(info),
        |handle| match crate::nt_registry::security::key_set(cur, handle, info, &bytes) { STATUS_SUCCESS => Ok(()), status => Err(status) },
        |object| { pipe_connected(&object)?; store(cur, &object, &incoming, info) });
    match result { Ok(()) => STATUS_SUCCESS, Err(status) => status }
}

/// A client pipe end cut off by its server's disconnect answers no
/// security (`STATUS_PIPE_DISCONNECTED`); the server end still does. # C: O(1)
fn pipe_connected(object: &NtObject) -> Result<(), u64> {
    if object.pipe_endpoint().is_some_and(|endpoint| endpoint.disconnected_client()) { return Err(STATUS_PIPE_DISCONNECTED); }
    Ok(())
}
const STATUS_PIPE_DISCONNECTED: u64 = 0xc000_00b0;

/// Store a set on a non-key object: a file's DACL becomes its mode; a
/// token never takes a label; every other object stores the parts in its
/// cell, defaulted from the caller's process token. # C: O(descriptor)
fn store(cur: &sched::Task, object: &NtObject, incoming: &ntsec::Descriptor, info: u32) -> Result<(), u64> {
    let subject = sched::nt_object::process_token(cur).subject();
    if let Some(file) = object.file().filter(|_| object.kind() == NtObjectType::File) {
        let stat = file.inode().getattr(&vfs::idmap::Idmap::identity());
        let owner = ntsec::sid::unix_id(stat.uid);
        let Some(mode) = policy::file_set(info, incoming, stat.mode as u32, &owner, &subject) else { return Ok(()); };
        let rv = crate::perms_common::do_chmod(&vfs::VfsPath::from_file(&file), mode as u16);
        return if rv < 0 { Err(crate::nt_file_status::status_from_errno(rv)) } else { Ok(()) };
    }
    let info = if object.kind() == NtObjectType::Token { policy::token_set_information(info) } else { info };
    if let Some(cell) = object.security() { cell.store(incoming, info, Some(&subject)); }
    Ok(())
}

/// Run `key` for a key handle and `other` for any other object, each after
/// the handle is found to carry `access`. # C: O(1) plus the branch
fn key_or<T>(cur: &sched::Task, raw: u32, access: u32, key: impl FnOnce(u32) -> Result<T, u64>,
             other: impl FnOnce(Arc<NtObject>) -> Result<T, u64>) -> Result<T, u64> {
    let object = resolve(cur, raw, access)?;
    if object.kind() == NtObjectType::Key { return key(raw); }
    other(object)
}
