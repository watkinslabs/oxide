//! The one handle resolver of the NT services: a caller's pseudo-handle
//! names its own process, thread or token; any other value is judged by the
//! process handle table in the object server's order (invalid handle, then
//! type mismatch, then access denied).

#![cfg(target_os = "oxide-kernel")]

use alloc::sync::Arc;
use sched::nt_object::{NtHandle, NtObject, NtObjectType};
use crate::nt_duplicate_policy::{source, Source};

const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;

/// The caller's own object a pseudo-handle source names; `None` for a
/// table value. # C: O(1)
pub(crate) fn own_object(cur: &sched::Task, kind: Source) -> Result<Option<Arc<NtObject>>, u64> {
    Ok(match kind {
        Source::Table => None,
        Source::CurrentProcess => Some(sched::nt_object::process_object(&cur.thread_group.leader_task().ok_or(STATUS_INVALID_HANDLE)?)),
        Source::CurrentThread => Some(sched::nt_object::thread_object(&sched::registry::lookup(cur.tid).ok_or(STATUS_INVALID_HANDLE)?)),
        Source::ProcessToken => Some(crate::nt_token::own_token_object(cur, crate::nt_token_pseudo::Own::Process)?),
        Source::EffectiveToken => Some(crate::nt_token::own_token_object(cur, crate::nt_token_pseudo::Own::Effective)?),
        // Names an object only while the thread impersonates.
        Source::ThreadToken => Some(crate::nt_token::own_token_object(cur, crate::nt_token_pseudo::Own::Thread)?),
    })
}

/// Resolve `raw` for the calling task to an object of `kind` (any when
/// `None`) holding `access`. A pseudo-handle carries every right. # C: O(1)
pub(crate) fn object(cur: &sched::Task, raw: u32, kind: Option<NtObjectType>, access: u32) -> Result<Arc<NtObject>, u64> {
    if let Some(own) = own_object(cur, source(raw))? {
        if kind.is_some_and(|kind| own.kind() != kind) { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
        return Ok(own);
    }
    cur.thread_group.nt_handles().get_checked(NtHandle::from_raw(raw), kind, access).map_err(|error| u64::from(error.status()))
}
