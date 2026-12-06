//! `NtDuplicateObject` decisions over two handle tables: what the source
//! names, the rights and flags of the duplicate, whether it reuses the
//! source's value, and when the source closes.

use alloc::sync::Arc;
use sched::nt_object::{NtHandle, NtHandleTable, NtObject, HANDLE_FLAG_PROTECT_FROM_CLOSE};
use crate::nt_access::{for_type, ObjectAccess, MAXIMUM_ALLOWED};

/// Pseudo-handle naming the calling process.
pub(crate) const CURRENT_PROCESS: u64 = u64::MAX;
/// Second spelling of the calling process's pseudo-handle.
pub(crate) const CURRENT_PROCESS_ALT: u64 = 0x7fff_ffff;
/// Source-handle spellings of the caller's own objects.
pub(crate) const CURRENT_PROCESS_HANDLE: u32 = 0xffff_ffff;
pub(crate) const CURRENT_PROCESS_HANDLE_ALT: u32 = 0x7fff_ffff;
pub(crate) const CURRENT_THREAD_HANDLE: u32 = 0xffff_fffe;
pub(crate) const CURRENT_PROCESS_TOKEN_HANDLE: u32 = 0xffff_fffc;
pub(crate) const CURRENT_THREAD_TOKEN_HANDLE: u32 = 0xffff_fffb;
pub(crate) const CURRENT_EFFECTIVE_TOKEN_HANDLE: u32 = 0xffff_fffa;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;
pub(crate) const DUPLICATE_CLOSE_SOURCE: u32 = 1;
pub(crate) const DUPLICATE_SAME_ACCESS: u32 = 2;
pub(crate) const DUPLICATE_SAME_ATTRIBUTES: u32 = 4;
/// Object attribute asking for an inheritable handle.
pub(crate) const OBJ_INHERIT: u32 = 0x2;
/// Handle flag a child process inherits through.
pub(crate) const HANDLE_FLAG_INHERIT: u32 = 0x1;
/// Bits of an access word the handle table keeps for its own flags.
const RESERVED_HANDLE_BITS: u32 = 0x0c00_0000;

/// Whether a process handle value names the caller's own process. # C: O(1)
pub(crate) const fn is_current_process(raw: u64) -> bool { raw == CURRENT_PROCESS || raw == CURRENT_PROCESS_ALT }

/// What a duplication's source handle names: an entry of the source table,
/// or one of the caller's own objects through a pseudo-handle — whatever
/// process the source table belongs to.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Source { Table, CurrentProcess, CurrentThread, ProcessToken, ThreadToken, EffectiveToken }

/// # C: O(1)
pub(crate) const fn source(raw: u32) -> Source {
    match raw {
        CURRENT_PROCESS_HANDLE | CURRENT_PROCESS_HANDLE_ALT => Source::CurrentProcess,
        CURRENT_THREAD_HANDLE => Source::CurrentThread,
        CURRENT_PROCESS_TOKEN_HANDLE => Source::ProcessToken,
        CURRENT_THREAD_TOKEN_HANDLE => Source::ThreadToken,
        CURRENT_EFFECTIVE_TOKEN_HANDLE => Source::EffectiveToken,
        _ => Source::Table,
    }
}

/// Rights a duplicate asks for: the type's mapping of the request, every right
/// for `MAXIMUM_ALLOWED`; objects carry no security descriptor, so a request
/// wider than the source is granted. # C: O(1)
pub(crate) const fn requested_access(access: &ObjectAccess, requested: u32) -> u32 {
    if requested & MAXIMUM_ALLOWED != 0 { return access.all; }
    access.map(requested) & !RESERVED_HANDLE_BITS
}

/// Handle flags of the new handle: `OBJ_INHERIT` marks it inheritable, and
/// `DUPLICATE_SAME_ATTRIBUTES` replaces that with the source handle's flags.
/// # C: O(1)
pub(crate) const fn duplicate_flags(attributes: u32, options: u32, source_flags: u32) -> u32 {
    if options & DUPLICATE_SAME_ATTRIBUTES != 0 { return source_flags; }
    if attributes & OBJ_INHERIT != 0 { HANDLE_FLAG_INHERIT } else { 0 }
}

/// One duplication request after both process handles resolved.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Duplicate { pub source: u32, pub access: u32, pub attributes: u32, pub options: u32 }

/// Duplicate `request.source` of `src` (or `own`, the object a pseudo-handle
/// names) into `dst`. A source with every right is a pseudo-handle; with
/// `DUPLICATE_SAME_ACCESS` the duplicate copies the source's rights. A
/// same-table duplicate that closes a closable source and asks no wider
/// rights keeps the source's value. A duplicate asking rights the source
/// lacks is checked against the object's descriptor for each of `checkers`
/// (the calling thread's impersonation token when it impersonates, then the
/// target process's token), any refusal `STATUS_ACCESS_DENIED`. Closing the
/// source is the caller's, by `closes_source`. # C: O(N_handles + aces * groups)
pub(crate) fn duplicate(src: &NtHandleTable, dst: &NtHandleTable, own: Option<Arc<NtObject>>, request: Duplicate,
                        checkers: &[&dyn Fn() -> ntsec::Subject]) -> Result<NtHandle, u64> {
    let handle = NtHandle::from_raw(request.source);
    let (object, src_access, src_flags, entry) = match own {
        Some(object) => { let all = for_type(object.kind()).all; (object, all, 0, false) }
        None => {
            let object = src.get(handle, 0).ok_or(STATUS_INVALID_HANDLE)?;
            (object, src.access(handle).unwrap_or(0), src.flags(handle).unwrap_or(0), true)
        }
    };
    let access = if request.options & DUPLICATE_SAME_ACCESS != 0 { src_access }
        else { requested_access(for_type(object.kind()), request.access) };
    let widened = access & !src_access != 0;
    let mut access = access;
    if widened {
        let sd = object.security().and_then(|cell| cell.get());
        for subject in checkers { access = crate::nt_access::checked_access(for_type(object.kind()), access, sd.as_deref(), *subject)?; }
    }
    let flags = duplicate_flags(request.attributes, request.options, src_flags);
    let same_table = core::ptr::eq(src, dst);
    if entry && same_table && !widened && request.options & DUPLICATE_CLOSE_SOURCE != 0
        && src_flags & HANDLE_FLAG_PROTECT_FROM_CLOSE == 0 && src.reassign(handle, access, flags).is_some() {
        return Ok(handle);
    }
    let duplicate = dst.insert(object, access).ok_or(STATUS_NO_MEMORY)?;
    let _ = dst.set_flags(duplicate, flags);
    Ok(duplicate)
}

/// Whether the source closes: under `DUPLICATE_CLOSE_SOURCE`, whatever the
/// duplication's outcome, unless the duplicate reused the source's value.
/// # C: O(1)
pub(crate) fn closes_source(options: u32, same_table: bool, source: u32, result: Result<NtHandle, u64>) -> bool {
    options & DUPLICATE_CLOSE_SOURCE != 0 && !(same_table && result.is_ok_and(|handle| handle.raw() == source))
}

#[cfg(test)]
#[path = "tests/nt_duplicate_policy.rs"]
mod tests;
