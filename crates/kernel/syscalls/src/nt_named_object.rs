//! Named-object create and open: the one path every native create and open
//! service takes from `OBJECT_ATTRIBUTES` to a handle. Decisions live in
//! `nt_named_create` (outcome, flags, admission), `nt_directory_abi` (path
//! syntax) and `nt_access` (rights); this module reads user memory and wires
//! them to the namespace and the handle table.

#![cfg(target_os = "oxide-kernel")]

use alloc::{string::String, sync::Arc, vec::Vec};
use sched::nt_object::{NsName, NtHandle, NtHandleTable, NtObject, NtObjectType, NamedObjectState};
use crate::nt_named_create::*;

const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;

/// Read a user `OBJECT_ATTRIBUTES`; a null pointer is no record. # C: O(1)
pub(crate) fn read_attributes(pointer: u64) -> Result<Option<Attributes>, u64> {
    if pointer == 0 { return Ok(None); }
    let fault = |_| STATUS_INVALID_PARAMETER;
    let length = uaccess::get_user_u32(pointer).map_err(fault)?;
    let root = uaccess::get_user_u64(pointer + crate::nt_object_name::ATTRIBUTES_ROOT_DIRECTORY).map_err(fault)?;
    let name = uaccess::get_user_u64(pointer + crate::nt_object_name::ATTRIBUTES_OBJECT_NAME).map_err(fault)?;
    let attributes = uaccess::get_user_u32(pointer + crate::nt_object_name::ATTRIBUTES_ATTRIBUTES).map_err(fault)?;
    let sd = uaccess::get_user_u64(pointer + crate::nt_object_name::ATTRIBUTES_SECURITY_DESCRIPTOR).map_err(fault)?;
    let name = if name == 0 { None } else {
        let length = uaccess::get_user_u32(name).map_err(fault)? as u16;
        Some((uaccess::get_user_u64(name + crate::nt_object_name::NAME_BUFFER).map_err(fault)?, length))
    };
    Ok(Some(Attributes { length, root, attributes, name, sd }))
}

fn read_units(buffer: u64, length: u16) -> Result<String, u64> {
    let bytes = crate::nt_object_name::name_bytes(length).ok_or(STATUS_OBJECT_NAME_INVALID)?;
    let mut raw = alloc::vec![0u8; bytes];
    uaccess::copy_from_user(&mut raw, buffer).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let units: Vec<u16> = raw.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    crate::nt_process_parameters::decode_utf16(&units).ok_or(STATUS_OBJECT_NAME_INVALID)
}

/// Where names below the root directory handle start: a named object at
/// its path, an unnamed directory at itself (the object server looks a name
/// up below the root object); any other unnamed object roots no name. No
/// right is needed. # C: O(N_namespace)
pub(crate) fn root_name(table: &NtHandleTable, root: u64) -> Result<NsName, u64> {
    if root > u32::MAX as u64 { return Err(STATUS_INVALID_HANDLE); }
    let object = table.get(NtHandle::from_raw(root as u32), 0).ok_or(STATUS_INVALID_HANDLE)?;
    if let Some(path) = sched::nt_object::object_name(&object) { return Ok(NsName::Absolute(path)); }
    if object.kind() == NtObjectType::Directory { Ok(NsName::Below(object, String::new())) } else { Err(STATUS_OBJECT_TYPE_MISMATCH) }
}

/// Resolve a named record to the absolute path its object lives at: the
/// name joined to the root, then links followed in every element (all but
/// the last under `OBJ_OPENLINK`) under the record's case rule. # C: O(depth × N_namespace)
pub(crate) fn resolve(table: &NtHandleTable, attrs: &Attributes) -> Result<NsName, u64> {
    let (buffer, length) = attrs.name.ok_or(STATUS_OBJECT_NAME_INVALID)?;
    let name = read_units(buffer, length)?;
    let root = if attrs.root == 0 { None } else { Some(root_name(table, attrs.root)?) };
    resolve_joined(root, &name, attrs.attributes)
}

/// The caller's identity as a security decision reads it. # C: O(groups)
pub(crate) fn caller_subject(acting: Acting) -> ntsec::Subject {
    let Some(cur) = sched::live::current() else { return ntsec::Subject::from_unix(u32::MAX, u32::MAX, &[]); };
    match acting {
        Acting::Process => sched::nt_object::process_token(cur).subject(),
        Acting::Effective => sched::nt_object::effective_token(cur).subject(),
    }
}

/// The security of an open: no descriptor, the caller's identity. # C: O(1)
pub(crate) const OPEN: Security<'static> = Security { sd: None, subject: &caller_subject };

/// The descriptor a create's attributes name, captured; none when the
/// record names none or its length is not admitted. A descriptor of another
/// revision is `STATUS_UNKNOWN_REVISION`, a malformed one
/// `STATUS_INVALID_SECURITY_DESCR`. # C: O(descriptor)
pub(crate) fn creation_descriptor(attrs: Option<Attributes>) -> Result<Option<ntsec::Descriptor>, u64> {
    let Some(a) = attrs.filter(|a| a.length == OBJECT_ATTRIBUTES_BYTES && a.sd != 0) else { return Ok(None); };
    let bytes = crate::nt_descriptor_capture::capture(a.sd)?;
    ntsec::Descriptor::decode(&bytes).map(Some).ok_or(crate::nt_descriptor_capture::STATUS_INVALID_SECURITY_DESCR)
}

fn publish_out(table: &NtHandleTable, handle: NtHandle, out: u64, status: u64) -> u64 {
    if uaccess::put_user_u64(out, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return STATUS_INVALID_PARAMETER; }
    status
}

/// Create service tail: give `object` the record's name (or open the object
/// already holding it under `OBJ_OPENIF`), install a handle with `access`
/// and write it to `out`. A refused name returns no handle and leaves no
/// name behind. # C: O(depth × N_namespace + N_handles)
pub(crate) fn create(table: &NtHandleTable, attr: u64, out: u64, object: Arc<NtObject>, access: u32) -> u64 {
    create_with(table, attr, out, object, access, 0, named_create)
}

/// `create` with attributes the service always adds and its own reading of
/// a held name (a symbolic link opened under `OBJ_OPENIF` reports success).
/// # C: O(depth × N_namespace + N_handles)
pub(crate) fn create_with(table: &NtHandleTable, attr: u64, out: u64, object: Arc<NtObject>, access: u32, forced: u32,
                          outcome: fn(NamedObjectState, u32) -> (u64, bool)) -> u64 {
    if uaccess::put_user_u64(out, 0).is_err() { return STATUS_INVALID_PARAMETER; }
    let attrs = match read_attributes(attr) { Ok(attrs) => attrs.map(|a| Attributes { attributes: a.attributes | forced, ..a }), Err(status) => return status };
    let sd = match creation_descriptor(attrs) { Ok(sd) => sd, Err(status) => return status };
    if let Err(status) = admit_attributes(attrs, false) { return status; }
    let flags = attrs.map_or(0, |a| a.attributes);
    let path = match attrs.filter(|_| names_object(attrs)) {
        Some(attrs) => match resolve(table, &attrs) { Ok(path) => Some(path), Err(status) => return status },
        None => None,
    };
    match create_in(table, path.as_ref(), flags, object, access, outcome, &Security { sd: sd.as_ref(), subject: &caller_subject }) {
        Ok((handle, status)) => publish_out(table, handle, out, status),
        Err(status) => status,
    }
}

/// Open service: name lookup, then the rights an open records
/// (`Security::open`), then the handle. # C: O(depth × N_namespace + N_handles)
pub(crate) fn open(table: &NtHandleTable, attr: u64, out: u64, kind: NtObjectType, desired: u32) -> u64 {
    if uaccess::put_user_u64(out, 0).is_err() { return STATUS_INVALID_PARAMETER; }
    let attrs = match read_attributes(attr) { Ok(attrs) => attrs, Err(status) => return status };
    let path = match named_path(table, attrs) { Ok(path) => path, Err(status) => return status };
    let flags = attrs.map_or(0, |a| a.attributes);
    match open_in(table, &path, flags, kind, desired, &OPEN) { Ok(handle) => publish_out(table, handle, out, STATUS_SUCCESS), Err(status) => status }
}

/// The resolved path an open's record names: admitted, named (an unrooted
/// empty name is a syntax error, a rooted one names the root, which is no
/// object of the opened type). # C: O(depth × N_namespace)
pub(crate) fn named_path(table: &NtHandleTable, attrs: Option<Attributes>) -> Result<NsName, u64> {
    admit_attributes(attrs, true)?;
    let attrs = attrs.ok_or(STATUS_INVALID_PARAMETER)?;
    if !names_object(Some(attrs)) {
        return Err(if attrs.root == 0 { crate::nt_directory_abi::STATUS_OBJECT_PATH_SYNTAX_BAD } else { STATUS_OBJECT_TYPE_MISMATCH });
    }
    resolve(table, &attrs)
}
