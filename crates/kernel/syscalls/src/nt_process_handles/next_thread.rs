//! Opening a handle to the next thread of one process.
//!
//! The walk is over the process's own threads, taken from the canonical task
//! registry rather than from any list this personality keeps of its own. The
//! order is the registry's, which is total and stable; what the contract fixes
//! is that every thread is reached exactly once and that running off the end
//! is a status of its own rather than a failure.

use super::{PROCESS_QUERY_INFORMATION_ACCESS, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_ACCESS_VIOLATION, STATUS_NO_MEMORY, STATUS_SUCCESS};
use crate::nt_thread_enum;

/// The walk has passed the last thread of the process.
const STATUS_NO_MORE_ENTRIES: u64 = 0x8000_001a;

/// Threads visible to the caller: live registry entries plus terminated thread
/// objects still held by one of its handles. System threads are not among them
/// (`31n§2`), and a task appears once even when both sources contain it.
/// # C: O(N_tasks + N_handles)
fn thread_order(tgid: u32, table: &sched::nt_object::NtHandleTable) -> alloc::vec::Vec<alloc::sync::Arc<sched::Task>> {
    let mut order: alloc::vec::Vec<alloc::sync::Arc<sched::Task>> = sched::registry::thread_group(tgid).into_iter()
        .filter(|task| !task.reaped.load(core::sync::atomic::Ordering::Acquire)
            && !task.kernel_thread.load(core::sync::atomic::Ordering::Acquire)
            && task.nt_teb() != 0
            && !task.nt_native_thread.lock().system_thread())
        .collect();
    for entry in table.snapshot() {
        if entry.object.kind() != sched::nt_object::NtObjectType::Thread { continue; }
        let Some(task) = entry.object.task() else { continue; };
        if task.tgid.load(core::sync::atomic::Ordering::Acquire) != tgid
            || task.kernel_thread.load(core::sync::atomic::Ordering::Acquire)
            || task.nt_teb() == 0
            || task.nt_native_thread.lock().system_thread() { continue; }
        if !order.iter().any(|held| held.tid == task.tid) { order.push(task); }
    }
    order.sort_unstable_by_key(|task| task.tid);
    order
}

/// Answer the next-thread service. # C: O(N_tasks)
pub fn dispatch(call: syscall::nt::NtCall) -> u64 {
    let (process, last, access, attributes, flags, out) =
        (call.args.a0, call.args.a1, call.args.a2 as u32, call.args.a3 as u32, call.args.a4 as u32, call.args.a5);
    if out == 0 { return STATUS_ACCESS_VIOLATION; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    if uaccess::put_user_u64(out, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
    if !nt_thread_enum::flags_admitted(flags) { return STATUS_INVALID_PARAMETER; }
    if !nt_thread_enum::attributes_admitted(attributes) { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    // The process must be named by a handle carrying the query right, and the
    // pseudo handle names the caller's own process.
    let tgid = if process == u64::MAX {
        cur.tgid.load(core::sync::atomic::Ordering::Acquire)
    } else {
        let target = match super::process_task(process, table, PROCESS_QUERY_INFORMATION_ACCESS) { Ok(target) => target, Err(status) => return status };
        target.tgid.load(core::sync::atomic::Ordering::Acquire)
    };
    // Zero requested rights cannot produce a thread handle. The native walk
    // therefore exhausts the candidate set and reports no-more-entries.
    if access == 0 { return STATUS_NO_MORE_ENTRIES; }
    // A supplied previous position must name a thread this process can see;
    // its identity, not its position, is what orders the rest of the walk.
    let last = if last == 0 { None } else {
        if last > u32::MAX as u64 { return STATUS_INVALID_HANDLE; }
        let handle = sched::nt_object::NtHandle::from_raw(last as u32);
        let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Thread), 0) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
        let Some(task) = object.task() else { return STATUS_INVALID_HANDLE; };
        Some(task.tid)
    };
    let order = thread_order(tgid, table);
    let tids: alloc::vec::Vec<u32> = order.iter().map(|task| task.tid).collect();
    let backwards = nt_thread_enum::walks_backwards(flags);
    let Some(tid) = nt_thread_enum::next_of(&tids, last, backwards) else { return STATUS_NO_MORE_ENTRIES; };
    let Some(task) = order.into_iter().find(|task| task.tid == tid) else { return STATUS_NO_MORE_ENTRIES; };
    let object = sched::nt_object::thread_object(&task);
    // Rights are granted as any open: generics expand, the maximum is every
    // right the thread's descriptor allows.
    let sd = object.security().and_then(|cell| cell.get());
    let effective = || crate::nt_named_object::caller_subject(crate::nt_named_create::Acting::Effective);
    let access = match crate::nt_process_policy::process_granted_access(access, &crate::nt_access::THREAD, sd.as_deref(), &effective) { Ok(access) => access, Err(status) => return status };
    let Some(native) = table.insert(object, access) else { return STATUS_NO_MEMORY; };
    let flags = nt_thread_enum::handle_flags_from_attributes(attributes);
    if flags != 0 { let _ = table.set_flags(native, flags); }
    if uaccess::put_user_u64(out, u64::from(native.raw())).is_err() {
        let _ = table.close(native);
        return STATUS_ACCESS_VIOLATION;
    }
    STATUS_SUCCESS
}
