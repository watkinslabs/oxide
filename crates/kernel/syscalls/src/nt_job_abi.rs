//! Job-object service decisions: handle and attribute admission order, the
//! information classes with their record sizes and layouts, and the status
//! each job-forest refusal reports. Ungated: the service shim is kernel-only.

extern crate alloc;
use alloc::vec::Vec;
use sched::nt_object::{JobError, NamedObjectState, NtJobLimits};

pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_OBJECT_NAME_EXISTS: u64 = 0x4000_0000;
pub(crate) const STATUS_MORE_ENTRIES: u64 = 0x0000_0105;
pub(crate) const STATUS_PROCESS_NOT_IN_JOB: u64 = 0x0000_0123;
pub(crate) const STATUS_PROCESS_IN_JOB: u64 = 0x0000_0124;
pub(crate) const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
pub(crate) const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
pub(crate) const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub(crate) const STATUS_NO_MEMORY: u64 = 0xc000_0017;
pub(crate) const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
pub(crate) const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
pub(crate) const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
pub(crate) const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
pub(crate) const STATUS_OBJECT_NAME_COLLISION: u64 = 0xc000_0035;
pub(crate) const STATUS_DATATYPE_MISALIGNMENT: u64 = 0x8000_0002;
pub(crate) const STATUS_PROCESS_IS_TERMINATING: u64 = 0xc000_010a;

pub(crate) const BASIC_ACCOUNTING: u32 = 1;
pub(crate) const BASIC_LIMIT: u32 = 2;
pub(crate) const BASIC_PROCESS_ID_LIST: u32 = 3;
pub(crate) const BASIC_UI_RESTRICTIONS: u32 = 4;
pub(crate) const ASSOCIATE_COMPLETION_PORT: u32 = 7;
pub(crate) const EXTENDED_LIMIT: u32 = 9;
/// First class number past the defined set; every class at or above it is a
/// parameter error before any other check.
pub(crate) const MAX_INFO_CLASS: u32 = 53;

pub(crate) const BASIC_ACCOUNTING_BYTES: usize = 48;
pub(crate) const BASIC_LIMIT_BYTES: usize = 64;
pub(crate) const EXTENDED_LIMIT_BYTES: usize = 144;
/// Two counts, then one pointer-sized id per slot; the record declares one slot.
pub(crate) const PROCESS_ID_LIST_HEADER: usize = 8;
pub(crate) const PROCESS_ID_BYTES: usize = 8;
pub(crate) const PROCESS_ID_LIST_BYTES: usize = PROCESS_ID_LIST_HEADER + PROCESS_ID_BYTES;
/// `{ CompletionKey, CompletionPort }`, two pointer-sized words.
pub(crate) const ASSOCIATE_COMPLETION_PORT_BYTES: usize = 16;
pub(crate) const BASIC_LIMIT_VALID_FLAGS: u32 = 0x0000_00ff;
pub(crate) const EXTENDED_LIMIT_VALID_FLAGS: u32 = 0x0000_7fff;
/// `OBJ_OPENIF`: open a same-typed object already holding the name.
pub(crate) const OBJ_OPENIF: u32 = 0x0000_0080;
/// `OBJ_PERMANENT`: the name outlives its last handle.
pub(crate) const OBJ_PERMANENT: u32 = 0x0000_0010;
/// x64 `OBJECT_ATTRIBUTES` size, the only `Length` admitted.
pub(crate) const OBJECT_ATTRIBUTES_BYTES: u32 = 48;

/// Status of one handle resolution, in admission order: a missing handle,
/// then an object of another type, then rights the handle lacks. # C: O(1)
pub(crate) const fn handle_status(present: bool, kind_ok: bool, access_ok: bool) -> Result<(), u64> {
    if !present { return Err(STATUS_INVALID_HANDLE); }
    if !kind_ok { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
    if !access_ok { return Err(STATUS_ACCESS_DENIED); }
    Ok(())
}

/// The `OBJECT_ATTRIBUTES` fields admission reads.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Attributes { pub length: u32, pub root: u64, pub attributes: u32,
    pub name: Option<(u64, u16)> }

/// Admit object attributes: a create may omit them, an open may not; the
/// length must be the x64 record's; a name buffer is WCHAR-aligned and its
/// length whole WCHARs; a root directory needs a name. # C: O(1)
pub(crate) fn admit_attributes(attributes: Option<Attributes>, open: bool) -> Result<(), u64> {
    let Some(a) = attributes else { return if open { Err(STATUS_INVALID_PARAMETER) } else { Ok(()) }; };
    if a.length != OBJECT_ATTRIBUTES_BYTES { return Err(STATUS_INVALID_PARAMETER); }
    match a.name {
        Some((buffer, _)) if buffer & 1 != 0 => Err(STATUS_DATATYPE_MISALIGNMENT),
        Some((_, length)) if length & 1 != 0 => Err(STATUS_OBJECT_NAME_INVALID),
        None if a.root != 0 => Err(STATUS_OBJECT_NAME_INVALID),
        _ => Ok(()),
    }
}

/// Whether the attributes name an object (a present, non-empty name). # C: O(1)
pub(crate) fn names_object(attributes: Option<Attributes>) -> bool {
    attributes.and_then(|a| a.name).is_some_and(|(_, length)| length != 0)
}

/// Outcome of creating under a name: the status and whether a handle is
/// returned. An existing same-typed object is opened only under `OBJ_OPENIF`;
/// otherwise a held name is a collision. # C: O(1)
pub(crate) const fn named_create(state: NamedObjectState, attributes: u32) -> (u64, bool) {
    let openif = attributes & OBJ_OPENIF != 0;
    match state {
        NamedObjectState::Created => (STATUS_SUCCESS, true),
        NamedObjectState::Existing if openif => (STATUS_OBJECT_NAME_EXISTS, true),
        NamedObjectState::TypeMismatch if openif => (STATUS_OBJECT_TYPE_MISMATCH, false),
        NamedObjectState::Existing | NamedObjectState::TypeMismatch => (STATUS_OBJECT_NAME_COLLISION, false),
        NamedObjectState::ParentMissing => (STATUS_OBJECT_NAME_NOT_FOUND, false),
    }
}

/// What one `NtSetInformationJobObject` call asks for.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum SetRequest { Limits { extended: bool }, CompletionPort, UiRestrictions }

/// Admit a set request by class and exact length; classes with no job state
/// behind them report `STATUS_NOT_IMPLEMENTED`. # C: O(1)
pub(crate) const fn set_request(class: u32, length: usize) -> Result<SetRequest, u64> {
    if class >= MAX_INFO_CLASS { return Err(STATUS_INVALID_PARAMETER); }
    match class {
        EXTENDED_LIMIT => if length == EXTENDED_LIMIT_BYTES { Ok(SetRequest::Limits { extended: true }) } else { Err(STATUS_INVALID_PARAMETER) },
        BASIC_LIMIT => if length == BASIC_LIMIT_BYTES { Ok(SetRequest::Limits { extended: false }) } else { Err(STATUS_INVALID_PARAMETER) },
        ASSOCIATE_COMPLETION_PORT => if length == ASSOCIATE_COMPLETION_PORT_BYTES { Ok(SetRequest::CompletionPort) } else { Err(STATUS_INVALID_PARAMETER) },
        BASIC_UI_RESTRICTIONS => Ok(SetRequest::UiRestrictions),
        _ => Err(STATUS_NOT_IMPLEMENTED),
    }
}

fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) }
fn u64_at(bytes: &[u8], at: usize) -> u64 { let mut w = [0u8; 8]; w.copy_from_slice(&bytes[at..at + 8]); u64::from_le_bytes(w) }

/// Decode a basic or extended limit record, refusing flags outside the
/// class's valid set. # C: O(1)
pub(crate) fn limits_from(bytes: &[u8], extended: bool) -> Result<NtJobLimits, u64> {
    let flags = u32_at(bytes, 16);
    let valid = if extended { EXTENDED_LIMIT_VALID_FLAGS } else { BASIC_LIMIT_VALID_FLAGS };
    if flags & !valid != 0 { return Err(STATUS_INVALID_PARAMETER); }
    Ok(NtJobLimits { flags, active_process_limit: u32_at(bytes, 40),
        process_memory_limit: if extended { u64_at(bytes, 112) } else { 0 },
        job_memory_limit: if extended { u64_at(bytes, 120) } else { 0 } })
}

/// `{ CompletionKey, CompletionPort }` of an association record. # C: O(1)
pub(crate) fn completion_port_from(bytes: &[u8]) -> (u64, u64) { (u64_at(bytes, 0), u64_at(bytes, 8)) }

/// What one `NtQueryInformationJobObject` call asks for.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum QueryRequest { Accounting, ProcessIds { capacity: usize }, Limits { extended: bool } }

/// Admit a query by class and minimum length. # C: O(1)
pub(crate) const fn query_request(class: u32, length: usize) -> Result<QueryRequest, u64> {
    if class >= MAX_INFO_CLASS { return Err(STATUS_INVALID_PARAMETER); }
    let (required, request) = match class {
        BASIC_ACCOUNTING => (BASIC_ACCOUNTING_BYTES, QueryRequest::Accounting),
        BASIC_PROCESS_ID_LIST => (PROCESS_ID_LIST_BYTES,
            QueryRequest::ProcessIds { capacity: length.saturating_sub(PROCESS_ID_LIST_HEADER) / PROCESS_ID_BYTES }),
        EXTENDED_LIMIT => (EXTENDED_LIMIT_BYTES, QueryRequest::Limits { extended: true }),
        BASIC_LIMIT => (BASIC_LIMIT_BYTES, QueryRequest::Limits { extended: false }),
        _ => return Err(STATUS_NOT_IMPLEMENTED),
    };
    if length < required { Err(STATUS_INFO_LENGTH_MISMATCH) } else { Ok(request) }
}

/// Basic accounting record: zero times and faults, then the total and active
/// process counts. # C: O(1)
pub(crate) fn accounting_record(total: u32, active: u32) -> [u8; BASIC_ACCOUNTING_BYTES] {
    let mut out = [0u8; BASIC_ACCOUNTING_BYTES];
    out[36..40].copy_from_slice(&total.to_le_bytes());
    out[40..44].copy_from_slice(&active.to_le_bytes());
    out
}

/// Basic or extended limit record carrying the stored limits. # C: O(1)
pub(crate) fn limits_record(limits: NtJobLimits, extended: bool) -> Vec<u8> {
    let mut out = alloc::vec![0u8; if extended { EXTENDED_LIMIT_BYTES } else { BASIC_LIMIT_BYTES }];
    out[16..20].copy_from_slice(&limits.flags.to_le_bytes());
    out[40..44].copy_from_slice(&limits.active_process_limit.to_le_bytes());
    if extended {
        out[112..120].copy_from_slice(&limits.process_memory_limit.to_le_bytes());
        out[120..128].copy_from_slice(&limits.job_memory_limit.to_le_bytes());
    }
    out
}

/// Process-id list record for `active` members of which `ids` fit, with the
/// bytes to report and the status: more entries when the slots ran out.
/// # C: O(N_ids)
pub(crate) fn process_id_list(ids: &[u32], active: u32, capacity: usize) -> (Vec<u8>, u64) {
    let listed = ids.len().min(capacity).min(active as usize);
    let mut out = Vec::with_capacity(PROCESS_ID_LIST_HEADER + listed * PROCESS_ID_BYTES);
    out.extend_from_slice(&active.to_le_bytes());
    out.extend_from_slice(&(listed as u32).to_le_bytes());
    for id in &ids[..listed] { out.extend_from_slice(&(*id as u64).to_le_bytes()); }
    (out, if capacity < active as usize { STATUS_MORE_ENTRIES } else { STATUS_SUCCESS })
}

/// Status a job-forest refusal reports. # C: O(1)
pub(crate) const fn job_error_status(error: JobError) -> u64 {
    match error { JobError::AccessDenied => STATUS_ACCESS_DENIED, JobError::PortAlreadySet => STATUS_INVALID_PARAMETER }
}

/// Handles a creation job-list record carries: whole pointer-sized slots. # C: O(1)
// Consumed by native process creation, which exists on x86-64 only.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) const fn job_list_count(size: u64) -> u64 { size / PROCESS_ID_BYTES as u64 }

#[cfg(test)]
#[path = "tests/nt_job_abi.rs"]
mod tests;
