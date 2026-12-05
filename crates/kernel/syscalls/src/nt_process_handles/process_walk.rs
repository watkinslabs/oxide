//! Whole-process services: suspend and resume every thread of a process,
//! and open the next process of the system's process walk.
//!
//! A process suspend is a thread suspend of each of its threads except the
//! system threads, which never take part in process suspension (`31n§2`);
//! a thread at its suspend limit keeps its count. The walk orders processes
//! by process id; a process whose open is refused is passed over.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use super::{STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_SUCCESS, SYNCHRONIZE};
use crate::nt_thread_enum;

const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
const CURRENT_PROCESS: u32 = 0xffff_ffff;
/// The walk has passed the last process.
const STATUS_NO_MORE_ENTRIES: u64 = 0x8000_001a;

/// The threads of `tgid` that process suspension reaches. # C: O(N_tasks)
fn members(tgid: u32) -> Vec<Arc<sched::Task>> {
    sched::registry::thread_group_members(tgid).into_iter()
        .filter(|task| !task.nt_termination.is_complete() && !task.nt_native_thread.lock().system_thread())
        .collect()
}

/// The process a handle names with `access`. # C: O(1)
fn process(cur: &sched::Task, raw: u64, access: u32) -> Result<Arc<sched::Task>, u64> {
    if raw as u32 == CURRENT_PROCESS { return cur.thread_group.leader_task().ok_or(STATUS_INVALID_HANDLE); }
    crate::nt_job::resolve(cur.thread_group.nt_handles(), raw, sched::nt_object::NtObjectType::Process, access)?
        .task().ok_or(STATUS_INVALID_HANDLE)
}

/// `NtSuspendProcess` / `NtResumeProcess`. # C: O(N_tasks)
pub(super) fn suspend_or_resume(call: syscall::nt::NtCall, suspend: bool) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let target = match process(&cur, call.args.a0, PROCESS_SUSPEND_RESUME) { Ok(target) => target, Err(status) => return status };
    for task in members(target.tgid.load(Ordering::Acquire)) {
        if suspend { let _ = task.nt_suspend(); }
        else if task.nt_resume() == 1 { sched::live::nt_suspend::resume_task(&task); }
    }
    STATUS_SUCCESS
}

/// Every NT process, by process id. # C: O(N_tasks)
fn process_order() -> Vec<u32> {
    let mut order: Vec<u32> = sched::registry::snapshot().into_iter()
        .filter(|task| task.tid == task.tgid.load(Ordering::Acquire) && task.is_nt_personality()
            && !task.reaped.load(Ordering::Acquire))
        .map(|task| task.tid)
        .collect();
    order.sort_unstable();
    order
}

/// `NtGetNextProcess(last, access, attributes, flags, out)`. # C: O(N_tasks)
pub(super) fn next(call: syscall::nt::NtCall) -> u64 {
    let (last, access, attributes, flags, out) =
        (call.args.a0, call.args.a1 as u32, call.args.a2 as u32, call.args.a3 as u32, call.args.a4);
    if !nt_thread_enum::flags_admitted(flags) || out == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let last = if last == 0 { None } else {
        match process(&cur, last, 0) { Ok(task) => Some(task.tgid.load(Ordering::Acquire)), Err(status) => return status }
    };
    let order = process_order();
    let backwards = nt_thread_enum::walks_backwards(flags);
    let mut position = last;
    while let Some(pid) = nt_thread_enum::next_of(&order, position, backwards) {
        position = Some(pid);
        let Some(task) = sched::registry::lookup(pid) else { continue; };
        let object = sched::nt_object::process_object(&task);
        let sd = object.security().and_then(|cell| cell.get());
        let effective = || crate::nt_named_object::caller_subject(crate::nt_named_create::Acting::Effective);
        let Ok(granted) = crate::nt_process_policy::process_granted_access(access, &crate::nt_access::PROCESS, SYNCHRONIZE, sd.as_deref(), &effective) else { continue; };
        let Some(handle) = table.insert(object, granted) else { return STATUS_NO_MEMORY; };
        let _ = table.set_flags(handle, nt_thread_enum::handle_flags_from_attributes(attributes));
        if uaccess::put_user_u64(out, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return STATUS_INVALID_PARAMETER; }
        return STATUS_SUCCESS;
    }
    STATUS_NO_MORE_ENTRIES
}
