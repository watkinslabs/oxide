//! Native open services for named objects (event, mutant, section,
//! semaphore, timer, completion port) and the symbolic-link create/open/query services. Each
//! is a thin shim over `nt_named_object`.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};
use sched::nt_object::{NamedObjectState, NtHandle, NtObjectType};
use crate::nt_access::SYMBOLIC_LINK_QUERY;
use crate::nt_named_create::{symbolic_link_create, OBJ_OPENLINK};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;

/// Route the named open and symbolic-link services. # C: O(1) plus the service
pub fn dispatch(call: NtCall) -> Option<u64> {
    let typed: Option<NtObjectType> = match call.service {
        NtService::NtOpenEvent => Some(NtObjectType::Event),
        NtService::NtOpenMutant => Some(NtObjectType::Mutant),
        NtService::NtOpenSection => Some(NtObjectType::Section),
        NtService::NtOpenSemaphore => Some(NtObjectType::Semaphore),
        NtService::NtOpenTimer => Some(NtObjectType::Timer),
        NtService::NtOpenIoCompletion => Some(NtObjectType::CompletionPort),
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
        (_, Some(kind)) => crate::nt_named_object::open(&table, a.a2, a.a0, kind, desired),
        (NtService::NtCreateSymbolicLinkObject, _) => create_link(&table, a.a0, desired, a.a2, a.a3),
        (NtService::NtOpenSymbolicLinkObject, _) => open_link(&table, a.a0, desired, a.a2),
        (NtService::NtCreateDirectoryObject, _) => crate::nt_named_object::create(&table, a.a2, a.a0, table.new_object(NtObjectType::Directory), desired),
        _ => query_link(&table, a.a0, a.a1, a.a2),
    })
}

fn link_outcome(state: NamedObjectState, attributes: u32) -> (u64, bool) {
    let (status, handle, _) = symbolic_link_create(state, attributes);
    (status, handle)
}

/// `NtCreateSymbolicLinkObject`: the handle cleared, then the target string
/// (`symbolic_link_target_admission`), then the attributes, then an empty
/// target; the link is created with `OBJ_OPENLINK`. # C: O(depth × N_namespace + target)
fn create_link(table: &sched::nt_object::NtHandleTable, out: u64, desired: u32, attr: u64, target: u64) -> u64 {
    use crate::nt_named_create::{symbolic_link_target_admission, STATUS_ACCESS_VIOLATION};
    if let Err(status) = crate::nt_named_object::clear_handle(out) { return status; }
    let (Ok(header), Ok(buffer)) = (uaccess::get_user_u32(target), uaccess::get_user_u64(target + 8)) else { return STATUS_ACCESS_VIOLATION; };
    let length = header as u16;
    if let Err(status) = symbolic_link_target_admission((header >> 16) as u16, buffer, attr) { return status; }
    match crate::nt_named_object::read_attributes(attr) {
        Ok(attrs) => if let Err(status) = crate::nt_named_create::admit_attributes(attrs, false) { return status; },
        Err(status) => return status,
    }
    let units = length as usize / 2;
    if units == 0 { return STATUS_INVALID_PARAMETER; }
    let mut raw = alloc::vec![0u8; units * 2];
    if uaccess::copy_from_user(&mut raw, buffer).is_err() { return STATUS_ACCESS_VIOLATION; }
    let words: alloc::vec::Vec<u16> = raw.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let Some(target) = crate::nt_process_parameters::decode_utf16(&words) else { return crate::nt_named_create::STATUS_OBJECT_NAME_INVALID; };
    crate::nt_named_object::create_with(table, attr, out, table.new_symbolic_link(target), desired, OBJ_OPENLINK, link_outcome)
}

/// `NtOpenSymbolicLinkObject`: the last element is never followed. The
/// mount manager's drive and volume links are reconciled with the drive
/// registry first, as before a `\??` listing. # C: O(depth × N_namespace)
fn open_link(table: &sched::nt_object::NtHandleTable, out: u64, desired: u32, attr: u64) -> u64 {
    if let Err(status) = crate::nt_named_object::clear_handle(out) { return status; }
    let attrs = match crate::nt_named_object::read_attributes(attr) {
        Ok(attrs) => attrs.map(|a| crate::nt_named_create::Attributes { attributes: a.attributes | OBJ_OPENLINK, ..a }),
        Err(status) => return status,
    };
    let target = match crate::nt_named_object::named_path(table, attrs) { Ok(target) => target, Err(status) => return status };
    let flags = attrs.map_or(0, |a| a.attributes);
    crate::nt_dos_links::reconcile();
    let handle = match crate::nt_named_object::open_target(table, target, flags, NtObjectType::SymbolicLink, desired) {
        Err(status) => return status,
        Ok(handle) => handle,
    };
    if uaccess::put_user_u64(out, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return crate::nt_named_create::STATUS_ACCESS_VIOLATION; }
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
    // The object namespace uses a single backslash as the resolver's root,
    // while Windows presents the target of the GLOBALROOT root link as an
    // empty string through the query API. Do not alter other link targets or
    // the resolver's path representation.
    let target = if link.target() == "\\" { "" } else { link.target() };
    let mut bytes = alloc::vec::Vec::new();
    for unit in target.encode_utf16() { bytes.extend_from_slice(&unit.to_ne_bytes()); }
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
