//! Native open services for named objects (event, mutant, section,
//! semaphore, timer, completion port) and the symbolic-link create/open/query services. Each
//! is a thin shim over `nt_named_object`.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};
use sched::nt_object::{NamedObjectState, NtHandle, NtObjectType};
use crate::nt_access::{ObjectAccess, DIRECTORY, EVENT, IO_COMPLETION, MUTANT, SECTION, SEMAPHORE, SYMBOLIC_LINK, SYMBOLIC_LINK_QUERY, TIMER};
use crate::nt_named_create::{symbolic_link_create, OBJ_OPENLINK};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;

/// Route the named open and symbolic-link services. # C: O(1) plus the service
pub fn dispatch(call: NtCall) -> Option<u64> {
    let typed: Option<(NtObjectType, &ObjectAccess)> = match call.service {
        NtService::NtOpenEvent => Some((NtObjectType::Event, &EVENT)),
        NtService::NtOpenMutant => Some((NtObjectType::Mutant, &MUTANT)),
        NtService::NtOpenSection => Some((NtObjectType::Section, &SECTION)),
        NtService::NtOpenSemaphore => Some((NtObjectType::Semaphore, &SEMAPHORE)),
        NtService::NtOpenTimer => Some((NtObjectType::Timer, &TIMER)),
        NtService::NtOpenIoCompletion => Some((NtObjectType::CompletionPort, &IO_COMPLETION)),
        NtService::NtCreateSymbolicLinkObject | NtService::NtOpenSymbolicLinkObject | NtService::NtQuerySymbolicLinkObject
            | NtService::NtCreateDirectoryObject => None,
        _ => return None,
    };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let table = cur.thread_group.nt_handles();
    let a = call.args;
    let desired = a.a1 as u32;
    Some(match (call.service, typed) {
        (_, Some((kind, access))) => {
            if a.a0 == 0 { return Some(STATUS_INVALID_PARAMETER); }
            if !access.admitted(desired) { return Some(STATUS_INVALID_PARAMETER); }
            crate::nt_named_object::open(&table, a.a2, a.a0, kind, desired)
        }
        (NtService::NtCreateSymbolicLinkObject, _) => {
            if a.a0 == 0 || a.a3 == 0 { return Some(STATUS_INVALID_PARAMETER); }
            let Some(access) = SYMBOLIC_LINK.grant(desired) else { return Some(STATUS_INVALID_PARAMETER); };
            let Some(target) = crate::nt_directory::read_name(a.a3) else { return Some(STATUS_INVALID_PARAMETER); };
            crate::nt_named_object::create_with(&table, a.a2, a.a0, table.new_symbolic_link(target), access, OBJ_OPENLINK, link_outcome)
        }
        (NtService::NtOpenSymbolicLinkObject, _) => open_link(&table, a.a0, desired, a.a2),
        (NtService::NtCreateDirectoryObject, _) => {
            if a.a0 == 0 { return Some(STATUS_INVALID_PARAMETER); }
            let Some(access) = DIRECTORY.grant(desired) else { return Some(STATUS_INVALID_PARAMETER); };
            crate::nt_named_object::create(&table, a.a2, a.a0, table.new_object(NtObjectType::Directory), access)
        }
        _ => query_link(&table, a.a0, a.a1, a.a2),
    })
}

fn link_outcome(state: NamedObjectState, attributes: u32) -> (u64, bool) {
    let (status, handle, _) = symbolic_link_create(state, attributes);
    (status, handle)
}

/// `NtOpenSymbolicLinkObject`: the last element is never followed. A drive or
/// volume link is derived from the drive registry, exactly as the `\??`
/// listing derives it. # C: O(depth × N_namespace)
fn open_link(table: &sched::nt_object::NtHandleTable, out: u64, desired: u32, attr: u64) -> u64 {
    if out == 0 || !SYMBOLIC_LINK.admitted(desired) { return STATUS_INVALID_PARAMETER; }
    if uaccess::put_user_u64(out, 0).is_err() { return STATUS_INVALID_PARAMETER; }
    let attrs = match crate::nt_named_object::read_attributes(attr) {
        Ok(attrs) => attrs.map(|a| crate::nt_named_create::Attributes { attributes: a.attributes | OBJ_OPENLINK, ..a }),
        Err(status) => return status,
    };
    let path = match crate::nt_named_object::named_path(table, attrs) { Ok(path) => path, Err(status) => return status };
    let flags = attrs.map_or(0, |a| a.attributes);
    let handle = match crate::nt_named_create::open_in(table, &path, flags, NtObjectType::SymbolicLink, desired) {
        Err(STATUS_OBJECT_NAME_NOT_FOUND) => {
            let Some(target) = crate::nt_dos_drive::dos_link_target(&path, &crate::nt_file_name_vfs::drive_roots()) else {
                return STATUS_OBJECT_NAME_NOT_FOUND;
            };
            let access = match crate::nt_access::open_access(&SYMBOLIC_LINK, desired) { Ok(access) => access, Err(status) => return status };
            match crate::nt_named_create::create_in(table, None, flags, table.new_symbolic_link(target), access, crate::nt_named_create::named_create) {
                Ok((handle, _)) => handle, Err(status) => return status,
            }
        }
        Err(status) => return status,
        Ok(handle) => handle,
    };
    if uaccess::put_user_u64(out, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

/// `NtQuerySymbolicLinkObject`: handle, then type, then right; the target
/// with its length, `STATUS_BUFFER_TOO_SMALL` when it does not fit.
/// # C: O(target)
fn query_link(table: &sched::nt_object::NtHandleTable, raw: u64, name: u64, returned: u64) -> u64 {
    if name == 0 || raw > u32::MAX as u64 { return STATUS_INVALID_PARAMETER; }
    let native = NtHandle::from_raw(raw as u32);
    let object = match table.get_checked(native, Some(NtObjectType::SymbolicLink), SYMBOLIC_LINK_QUERY) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(link) = object.symbolic_link() else { return STATUS_OBJECT_TYPE_MISMATCH; };
    let mut bytes = alloc::vec::Vec::new();
    for unit in link.target().encode_utf16() { bytes.extend_from_slice(&unit.to_ne_bytes()); }
    bytes.extend_from_slice(&0u16.to_ne_bytes());
    let Some(required) = u16::try_from(bytes.len()).ok() else { return STATUS_INVALID_PARAMETER; };
    let Ok(header) = uaccess::get_user_u32(name) else { return STATUS_INVALID_PARAMETER; };
    let max = (header >> 16) as u16;
    if returned != 0 && uaccess::put_user_u32(returned, required as u32).is_err() { return STATUS_INVALID_PARAMETER; }
    if max < required { return STATUS_BUFFER_TOO_SMALL; }
    let Ok(buffer) = uaccess::get_user_u64(name + 8) else { return STATUS_INVALID_PARAMETER; };
    if buffer == 0 || uaccess::copy_to_user(buffer, &bytes).is_err()
        || uaccess::copy_to_user(name, &(required - 2).to_ne_bytes()).is_err() { return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}
