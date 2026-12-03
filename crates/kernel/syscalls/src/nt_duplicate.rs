//! Native NT handle duplication over the process-local object table.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::NtCall;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
use crate::nt_duplicate_policy::{duplicate_access, source, source_access, Source, DUPLICATE_CLOSE_SOURCE};

/// Duplicate one process-local NT handle from the seven-argument service
/// shape: three handles, the output handle pointer, and three `ULONG`s the
/// caller stored into frame words. Reading them from a record the caller
/// never built refused every duplication.
/// # C: O(1) plus one handle-table insertion
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service != syscall::nt::NtService::DuplicateObject { return None; }
    let Some(access) = crate::nt_dispatch::stack_argument(4) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(attributes) = crate::nt_dispatch::stack_argument(5) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(options) = crate::nt_dispatch::stack_argument(6) else { return Some(STATUS_INVALID_PARAMETER); };
    let request = crate::nt_obj_sig::duplicate_object([call.args.a0, call.args.a1, call.args.a2,
        call.args.a3, access, attributes, options]);
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    if !crate::nt_duplicate_policy::duplicate_admitted(request.source_process, request.target_process,
        request.target, request.options) {
        return Some(STATUS_INVALID_PARAMETER);
    }
    let table = cur.thread_group.nt_handles();
    let kind = source(request.source);
    let source_handle = sched::nt_object::NtHandle::from_raw(request.source);
    let entry_access = match kind {
        Source::Table => { let Some(granted) = table.access(source_handle) else { return Some(STATUS_INVALID_HANDLE); }; granted }
        Source::CurrentProcess | Source::CurrentThread => 0,
    };
    let access = match duplicate_access(source_access(kind, entry_access), request.access, request.options) {
        Ok(access) => access, Err(status) => return Some(status),
    };
    // A pseudo-handle names the caller's own process or thread: the duplicate
    // is a real handle to that object, as an open of it would return.
    let duplicate = match kind {
        Source::Table => table.duplicate(source_handle, access),
        Source::CurrentProcess => cur.thread_group.leader_task().and_then(|task| table.insert(table.new_process(task), access)),
        Source::CurrentThread => sched::registry::lookup(cur.tid).and_then(|task| table.insert(table.new_thread(task), access)),
    };
    let Some(duplicate) = duplicate else { return Some(STATUS_INVALID_HANDLE); };
    let source_flags = if kind == Source::Table { table.flags(source_handle).unwrap_or(0) } else { 0 };
    let flags = crate::nt_duplicate_policy::duplicate_flags(request.attributes, request.options, source_flags);
    let _ = table.set_flags(duplicate, flags);
    if uaccess::put_user_u64(request.target, u64::from(duplicate.raw())).is_err() {
        let _ = table.close(duplicate);
        return Some(STATUS_INVALID_PARAMETER);
    }
    // Closing a pseudo-handle closes nothing.
    if request.options & DUPLICATE_CLOSE_SOURCE != 0 && kind == Source::Table {
        // Source consumption is a normal NT close: object-specific owners
        // must observe it, while protected sources remain live.
        let _ = crate::nt_dispatch::close_native_handle(&table, source_handle.raw());
    }
    Some(STATUS_SUCCESS)
}
