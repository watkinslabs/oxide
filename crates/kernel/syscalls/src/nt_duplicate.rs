//! Native NT handle duplication between process handle tables.

#![cfg(target_os = "oxide-kernel")]

use alloc::sync::Arc;
use syscall::nt::NtCall;
use sched::nt_object::{NtObject, NtObjectType};
use crate::nt_duplicate_policy::{closes_source, duplicate, is_current_process, source, Duplicate, Source};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;

/// Resolve a process handle the caller holds with `PROCESS_DUP_HANDLE`.
/// # C: O(1)
fn process(cur: &sched::Task, raw: u64) -> Result<Arc<sched::Task>, u64> {
    if is_current_process(raw) { return cur.thread_group.leader_task().ok_or(STATUS_INVALID_HANDLE); }
    let object = crate::nt_job::resolve(cur.thread_group.nt_handles(), raw, NtObjectType::Process, crate::nt_access::PROCESS_DUP_HANDLE)?;
    object.task().ok_or(STATUS_INVALID_HANDLE)
}

/// The caller's own object a pseudo-handle source names. # C: O(1)
fn own_object(cur: &sched::Task, kind: Source) -> Result<Option<Arc<NtObject>>, u64> {
    let table = cur.thread_group.nt_handles();
    Ok(match kind {
        Source::Table => None,
        Source::CurrentProcess => Some(table.new_process(cur.thread_group.leader_task().ok_or(STATUS_INVALID_HANDLE)?)),
        Source::CurrentThread => Some(table.new_thread(sched::registry::lookup(cur.tid).ok_or(STATUS_INVALID_HANDLE)?)),
        Source::ProcessToken => Some(crate::nt_token::own_token_object(cur, crate::nt_token_pseudo::Own::Process)?),
        Source::EffectiveToken => Some(crate::nt_token::own_token_object(cur, crate::nt_token_pseudo::Own::Effective)?),
        // Names an object only while the thread impersonates.
        Source::ThreadToken => Some(crate::nt_token::own_token_object(cur, crate::nt_token_pseudo::Own::Thread)?),
    })
}

/// `NtDuplicateObject(source_process, source, target_process, target,
/// access, attributes, options)`: three handles, the output pointer (null
/// allowed) and three `ULONG`s in frame words. The output is zeroed first;
/// the source closes under `DUPLICATE_CLOSE_SOURCE` once its process
/// resolved, whatever else failed. # C: O(N_handles)
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service != syscall::nt::NtService::DuplicateObject { return None; }
    let Some(access) = crate::nt_dispatch::stack_argument(4) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(attributes) = crate::nt_dispatch::stack_argument(5) else { return Some(STATUS_INVALID_PARAMETER); };
    let Some(options) = crate::nt_dispatch::stack_argument(6) else { return Some(STATUS_INVALID_PARAMETER); };
    let request = crate::nt_obj_sig::duplicate_object([call.args.a0, call.args.a1, call.args.a2,
        call.args.a3, access, attributes, options]);
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    if request.target != 0 && uaccess::put_user_u64(request.target, 0).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    let src_task = match process(&cur, request.source_process) { Ok(task) => task, Err(status) => return Some(status) };
    let src = src_task.thread_group.nt_handles();
    let dst_task = process(&cur, request.target_process);
    let result = match (&dst_task, own_object(&cur, source(request.source))) {
        (Err(status), _) => Err(*status),
        (_, Err(status)) => Err(status),
        (Ok(dst_task), Ok(own)) => duplicate(src, dst_task.thread_group.nt_handles(), own,
            Duplicate { source: request.source, access: request.access, attributes: request.attributes, options: request.options }),
    };
    let same_table = dst_task.as_ref().is_ok_and(|dst| core::ptr::eq(src, dst.thread_group.nt_handles()));
    if closes_source(request.options, same_table, request.source, result) && source(request.source) == Source::Table {
        // Source consumption is a normal NT close: object-specific owners
        // observe it, and a protected source stays.
        let _ = crate::nt_dispatch::close_native_handle(src, request.source);
    }
    let duplicate = match result { Ok(handle) => handle, Err(status) => return Some(status) };
    if request.target != 0 && uaccess::put_user_u64(request.target, u64::from(duplicate.raw())).is_err() {
        if let Ok(dst) = &dst_task { let _ = dst.thread_group.nt_handles().close(duplicate); }
        return Some(STATUS_INVALID_PARAMETER);
    }
    Some(STATUS_SUCCESS)
}
