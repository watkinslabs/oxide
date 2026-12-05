//! Native object-manager directory boundary for the Windows personality.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};

const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
use crate::nt_access::DIRECTORY_QUERY;

/// Open a named object-manager directory through the canonical NT namespace.
/// # C: O(1) plus one user write
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == NtService::NtQueryDirectoryObject { return Some(query(call)); }
    if call.service != NtService::OpenDirectoryObject { return None; }
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() || call.args.a0 == 0 { return Some(STATUS_INVALID_PARAMETER); }
    let table = cur.thread_group.nt_handles();
    Some(crate::nt_named_object::open(&table, call.args.a2, call.args.a0, sched::nt_object::NtObjectType::Directory, call.args.a1 as u32))
}

fn query(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(return_length) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::directory_object_query(args, [return_length]) else {
        return STATUS_INVALID_PARAMETER;
    };
    let (restart, context) = (request.restart, request.context);
    let table = cur.thread_group.nt_handles();
    let handle = sched::nt_object::NtHandle::from_raw(request.directory);
    let object = match crate::nt_job::resolve(&table, u64::from(handle.raw()), sched::nt_object::NtObjectType::Directory, DIRECTORY_QUERY) {
        Ok(object) => object, Err(status) => return status,
    };
    let mut entries = sched::nt_object::directory_entries(&object);
    if sched::nt_object::directory_path(&object).is_some_and(|path| crate::nt_dos_drive::is_dos_devices_directory(&path)) {
        entries = crate::nt_dos_drive::with_dos_links(entries, &crate::nt_file_name_vfs::drive_roots());
    }
    // The context is read only to continue an enumeration.
    let index = if restart { 0 } else { match uaccess::get_user_u32(context) { Ok(start) => start as usize, Err(_) => return STATUS_ACCESS_VIOLATION } };
    let listing = syscall::nt_directory_list::list(&entries, index, request.size as usize, request.single_entry, request.buffer);
    if !listing.bytes.is_empty() && uaccess::copy_to_user(request.buffer, &listing.bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
    if let Some(next) = listing.context { if uaccess::put_user_u32(context, next).is_err() { return STATUS_ACCESS_VIOLATION; } }
    if return_length != 0 && uaccess::put_user_u32(return_length, listing.returned).is_err() { return STATUS_ACCESS_VIOLATION; }
    u64::from(listing.status)
}

/// Resolve the object path a user `OBJECT_ATTRIBUTES` names, under its
/// case and link rules. # C: O(depth × N_namespace)
pub(crate) fn resolve_object_path(attributes: u64, table: &sched::nt_object::NtHandleTable) -> Result<alloc::string::String, u64> {
    let attrs = crate::nt_named_object::read_attributes(attributes)?;
    crate::nt_named_create::admit_attributes(attrs, true)?;
    // A device or console name is reached by path; below an unnamed
    // directory there is none.
    let name = crate::nt_named_object::resolve(table, &attrs.ok_or(STATUS_INVALID_PARAMETER)?)?;
    name.absolute().map(alloc::string::String::from).ok_or(crate::nt_named_create::STATUS_OBJECT_TYPE_MISMATCH)
}

/// Whether the user object attributes at `attributes` name an object. A
/// record whose `ObjectName` is null or empty creates an unnamed object; an
/// unreadable record answers true so the name resolution refuses it.
/// # C: O(1)
pub(crate) fn names_object(attributes: u64) -> bool {
    if attributes == 0 { return false; }
    let Ok(name) = uaccess::get_user_u64(attributes + 16) else { return true; };
    let length = if name == 0 { 0 } else { match uaccess::get_user_u32(name) { Ok(raw) => raw as u16, Err(_) => return true } };
    crate::nt_named_create::names_object(Some(crate::nt_named_create::Attributes {
        length: crate::nt_named_create::OBJECT_ATTRIBUTES_BYTES, root: 0, attributes: 0,
        name: (name != 0).then_some((name, length)), sd: 0 }))
}

pub(crate) fn read_name(pointer: u64) -> Option<alloc::string::String> {
    if pointer == 0 { return None; }
    let length = uaccess::get_user_u32(pointer).ok()? as usize & 0xffff;
    let buffer = uaccess::get_user_u64(pointer + 8).ok()?;
    if length == 0 || length > 32 * 1024 || length & 1 != 0 || buffer == 0 { return None; }
    let mut bytes = alloc::vec![0u8; length];
    uaccess::copy_from_user(&mut bytes, buffer).ok()?;
    let units: alloc::vec::Vec<u16> = bytes.chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    crate::nt_process_parameters::decode_utf16(&units)
}

/// Decode Wine's inline object attributes (root, attributes word, security
/// descriptor and name lengths, then the name) into the canonical object path
/// and the attributes word. # C: O(name length) plus one directory lookup
pub(crate) fn resolve_wine_object_path(data: u64, size: u32, table: &sched::nt_object::NtHandleTable) -> Result<WineObject, u64> {
    if data == 0 || size < 16 { return Err(STATUS_ACCESS_VIOLATION); }
    let fault = |_| STATUS_INVALID_PARAMETER;
    let root = uaccess::get_user_u32(data).map_err(fault)?;
    let attributes = uaccess::get_user_u32(data + 4).map_err(fault)?;
    let sd_len = uaccess::get_user_u32(data + 8).map_err(fault)? as usize;
    let name_len = uaccess::get_user_u32(data + 12).map_err(fault)? as usize;
    if 16 + sd_len + name_len > size as usize { return Err(STATUS_ACCESS_VIOLATION); }
    let sd = if sd_len == 0 { None } else {
        let mut bytes = alloc::vec![0u8; sd_len];
        uaccess::copy_from_user(&mut bytes, data + 16).map_err(fault)?;
        Some(crate::nt_object_security_policy::server_descriptor(&bytes).ok_or(crate::nt_descriptor_capture::STATUS_INVALID_SECURITY_DESCR)?)
    };
    if name_len & 1 != 0 || name_len >= 65534 { return Err(crate::nt_named_create::STATUS_OBJECT_NAME_INVALID); }
    if name_len == 0 { return Ok(WineObject { path: None, attributes, sd }); }
    let root_name = if root == 0 { None } else { Some(crate::nt_named_object::root_name(table, u64::from(root))?) };
    let name_addr = data + 16 + sd_len as u64;
    let mut bytes = alloc::vec![0u8; name_len];
    uaccess::copy_from_user(&mut bytes, name_addr).map_err(fault)?;
    let units = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<alloc::vec::Vec<_>>();
    let name = crate::nt_process_parameters::decode_utf16(&units).ok_or(crate::nt_named_create::STATUS_OBJECT_NAME_INVALID)?;
    Ok(WineObject { path: Some(crate::nt_named_create::resolve_joined(root_name, &name, attributes)?), attributes, sd })
}

/// A server request's object attributes: the resolved name (none for an
/// unnamed object), the attribute flags and the creator's descriptor.
pub(crate) struct WineObject { pub path: Option<sched::nt_object::NsName>, pub attributes: u32, pub sd: Option<ntsec::Descriptor> }
