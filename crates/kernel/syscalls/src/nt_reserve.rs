//! Reserve objects: `NtAllocateReserveObject`, and the reserve handle an APC
//! queue names (`NtQueueApcThreadEx`, `NtQueueApcThreadEx2`).
//!
//! A user-APC reserve is storage for one queued APC: an APC queued through it
//! binds it until the APC leaves its thread's queue, and a second queue
//! through a bound reserve is `STATUS_INVALID_PARAMETER_2`. An I/O-completion
//! reserve is a distinct type; naming it where a user-APC reserve is expected
//! is a type mismatch. Reserve objects are never named.

use syscall::nt::NtCall;
#[cfg(target_os = "oxide-kernel")]
use syscall::nt::NtService;

pub const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
pub const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
pub const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
/// A reserve already holding a queued APC.
pub const STATUS_INVALID_PARAMETER_2: u64 = 0xc000_00f0;

/// `MEMORY_RESERVE_OBJECT_TYPE`: `MemoryReserveObjectTypeUserApc`.
pub const MEMORY_RESERVE_USER_APC: u32 = 0;
/// `MEMORY_RESERVE_OBJECT_TYPE`: `MemoryReserveObjectTypeIoCompletion`.
pub const MEMORY_RESERVE_IO_COMPLETION: u32 = 1;
/// Rights every reserve handle is created with: `STANDARD_RIGHTS_REQUIRED`
/// plus both type-specific rights, whatever the caller asked.
pub const RESERVE_HANDLE_ACCESS: u32 = 0x000f_0003;
/// `NtQueueApcThreadEx` carries its APC flags in the reserve handle's two
/// low bits; a handle value never uses them.
pub const EX_FLAG_BITS: u64 = 0x3;

/// Object kind of reserve type `raw`; `None` refuses it. # C: O(1)
pub fn reserve_kind(raw: u32) -> Option<sched::nt_object::NtObjectType> {
    match raw {
        MEMORY_RESERVE_USER_APC => Some(sched::nt_object::NtObjectType::UserApcReserve),
        MEMORY_RESERVE_IO_COMPLETION => Some(sched::nt_object::NtObjectType::IoCompletionReserve),
        _ => None,
    }
}

/// `NtAllocateReserveObject` refusal before any object exists: a name is
/// `STATUS_OBJECT_NAME_INVALID` before the type is read, an unknown type
/// `STATUS_INVALID_PARAMETER`. # C: O(1)
pub fn allocate_refusal(named: bool, raw_type: u32) -> Option<u64> {
    if named { return Some(STATUS_OBJECT_NAME_INVALID); }
    if reserve_kind(raw_type).is_none() { return Some(STATUS_INVALID_PARAMETER); }
    None
}

/// `NtQueueApcThreadEx`'s reserve word split into the reserve handle and the
/// APC flags its low bits carry. # C: O(1)
pub const fn split_ex(word: u64) -> (u64, u32) { (word & !EX_FLAG_BITS, (word & EX_FLAG_BITS) as u32) }

/// What a reserve handle value names before the handle table is consulted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReserveRef {
    /// No reserve: the APC is queued from the thread's own storage.
    None,
    /// A pseudo handle (current process, thread or a token): some object
    /// that is no reserve.
    Pseudo,
    /// A handle-table entry.
    Handle(u32),
    /// A value no handle has.
    Invalid,
}

/// Handle values of the pseudo handles a reserve position resolves: the
/// effective, impersonation and primary token, the current thread and the
/// current process (both spellings).
const PSEUDO: [u32; 6] = [0xffff_fffa, 0xffff_fffb, 0xffff_fffc, 0xffff_fffe, 0x7fff_ffff, 0xffff_ffff];

/// Classify reserve handle value `raw`, a pointer-sized handle that is a
/// sign-extended 32-bit value or none. # C: O(1)
pub fn reserve_ref(raw: u64) -> ReserveRef {
    if raw == 0 { return ReserveRef::None; }
    if (raw as i64) != i64::from(raw as i32) { return ReserveRef::Invalid; }
    let handle = raw as u32;
    if PSEUDO.contains(&handle) { ReserveRef::Pseudo } else { ReserveRef::Handle(handle) }
}

/// `NtAllocateReserveObject(handle_out, attributes, type)`: the handle is
/// cleared, the attributes read, then the refusals; the object is unnamed
/// and its handle carries `RESERVE_HANDLE_ACCESS` and the attributes'
/// inheritance. # C: O(N_handles)
#[cfg(target_os = "oxide-kernel")]
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service != NtService::NtAllocateReserveObject { return None; }
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let (out, attr, raw_type) = (call.args.a0, call.args.a1, call.args.a2 as u32);
    if let Err(status) = crate::nt_named_object::clear_handle(out) { return Some(status); }
    let attrs = match crate::nt_named_object::read_attributes(attr) { Ok(attrs) => attrs, Err(status) => return Some(status) };
    if let Some(status) = allocate_refusal(crate::nt_named_create::names_object(attrs), raw_type) { return Some(status); }
    let Some(kind) = reserve_kind(raw_type) else { return Some(STATUS_INVALID_PARAMETER); };
    let table = cur.thread_group.nt_handles();
    let object = table.new_object(kind);
    Some(crate::nt_named_object::create(&table, attr, out, object, RESERVE_HANDLE_ACCESS))
}

#[cfg(not(target_os = "oxide-kernel"))]
pub fn dispatch(_call: NtCall) -> Option<u64> { None }

/// Bind the user-APC reserve `raw` names for one queued APC: `Ok(None)` for
/// no reserve; a pseudo handle or another type is a type mismatch, a value
/// no handle has `STATUS_INVALID_HANDLE`, a reserve another APC holds
/// `STATUS_INVALID_PARAMETER_2`. # C: O(1)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn bind_apc_reserve(table: &sched::nt_object::NtHandleTable, raw: u64) -> Result<Option<sched::nt_apc::ReserveBinding>, u64> {
    let handle = match reserve_ref(raw) {
        ReserveRef::None => return Ok(None),
        ReserveRef::Pseudo => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        ReserveRef::Invalid => return Err(STATUS_INVALID_HANDLE),
        ReserveRef::Handle(handle) => handle,
    };
    let object = table.get_checked(sched::nt_object::NtHandle::from_raw(handle), Some(sched::nt_object::NtObjectType::UserApcReserve), 0)
        .map_err(|error| u64::from(error.status()))?;
    let reserve = object.apc_reserve().ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
    reserve.try_bind().map(Some).ok_or(STATUS_INVALID_PARAMETER_2)
}

#[cfg(test)]
#[path = "tests/nt_reserve.rs"]
mod tests;
