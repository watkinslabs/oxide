//! Native object-manager directory boundary for the Windows personality.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};

const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
use crate::nt_access::{DIRECTORY, DIRECTORY_QUERY, DIRECTORY_TRAVERSE};

/// Open a named object-manager directory through the canonical NT namespace.
/// # C: O(1) plus one user write
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == NtService::NtQueryDirectoryObject { return Some(query(call)); }
    if call.service != NtService::OpenDirectoryObject { return None; }
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() || call.args.a0 == 0 || call.args.a2 == 0 { return Some(STATUS_INVALID_PARAMETER); }
    let Some(granted_access) = DIRECTORY.grant(call.args.a1 as u32) else { return Some(STATUS_INVALID_PARAMETER); };
    let table = cur.thread_group.nt_handles();
    let Some(path) = resolve_object_path(call.args.a2, &table) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(handle) = table.open_directory(&path, granted_access) else {
        return Some(STATUS_OBJECT_NAME_NOT_FOUND);
    };
    if uaccess::put_user_u64(call.args.a0, u64::from(handle.raw())).is_err() {
        let _ = table.close(handle);
        return Some(STATUS_INVALID_PARAMETER);
    }
    Some(0)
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
    let Some(object) = table.get(handle, DIRECTORY_QUERY) else { return STATUS_INVALID_HANDLE; };
    if object.kind() != sched::nt_object::NtObjectType::Directory { return STATUS_INVALID_HANDLE; }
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

pub(crate) fn resolve_object_path(attributes: u64, table: &sched::nt_object::NtHandleTable) -> Option<alloc::string::String> {
    resolve_object_path_mode(attributes, table, true)
}

pub(crate) fn resolve_object_path_no_follow(attributes: u64, table: &sched::nt_object::NtHandleTable) -> Option<alloc::string::String> {
    resolve_object_path_mode(attributes, table, false)
}

fn resolve_object_path_mode(attributes: u64, table: &sched::nt_object::NtHandleTable,
                            follow_links: bool) -> Option<alloc::string::String> {
    if attributes == 0 || uaccess::get_user_u32(attributes).ok()? < 48 { return None; }
    let root = uaccess::get_user_u64(attributes + 8).ok()?;
    let name_ptr = uaccess::get_user_u64(attributes + 16).ok()?;
    let name = read_name(name_ptr)?;
    if root > u32::MAX as u64 { return None; }
    let root_path = if root == 0 { Some("\\".into()) } else {
        let object = table.get(sched::nt_object::NtHandle::from_raw(root as u32), DIRECTORY_TRAVERSE)?;
        sched::nt_object::directory_path(&object)
    };
    let path = crate::nt_directory_abi::join_path(root_path.as_deref(), &name)?;
    if follow_links { sched::nt_object::resolve_symbolic_links(&path).ok() }
    else { sched::nt_object::resolve_parent_symbolic_links(&path).ok() }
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
        name: (name != 0).then_some((name, length)) }))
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

/// Decode Wine's inline object attributes into the canonical NT object path.
/// # C: O(name length) plus one directory lookup
pub(crate) fn resolve_wine_object_path(data: u64, size: u32, table: &sched::nt_object::NtHandleTable) -> Option<alloc::string::String> {
    if data == 0 || size < 16 { return None; }
    let root = uaccess::get_user_u32(data).ok()?;
    let sd_len = uaccess::get_user_u32(data + 8).ok()? as usize;
    let name_len = uaccess::get_user_u32(data + 12).ok()? as usize;
    if sd_len != 0 || name_len == 0 || name_len & 1 != 0 || name_len >= 65534 || 16usize.checked_add(sd_len)?.checked_add(name_len)? > size as usize { return None; }
    let root_path = if root == 0 { Some("\\".into()) } else {
        let object = table.get(sched::nt_object::NtHandle::from_raw(root), DIRECTORY_TRAVERSE)?;
        sched::nt_object::directory_path(&object)
    }?;
    let name_addr = data.checked_add(16)?.checked_add(sd_len as u64)?;
    let mut bytes = alloc::vec![0u8; name_len];
    uaccess::copy_from_user(&mut bytes, name_addr).ok()?;
    let units = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<alloc::vec::Vec<_>>();
    let name = crate::nt_process_parameters::decode_utf16(&units)?;
    let path = crate::nt_directory_abi::join_path(Some(&root_path), &name)?;
    sched::nt_object::resolve_symbolic_links(&path).ok()
}
