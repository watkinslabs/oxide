//! Native NT process/thread handle acquisition for the current NT process.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtObjectCall};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;
const STATUS_INVALID_CID: u64 = 0xc000_000b;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const PROCESS_TERMINATE: u32 = 0x0000_0001;
pub(crate) const PROCESS_CREATE_THREAD: u32 = 0x0000_0002;
pub(crate) const PROCESS_QUERY_INFORMATION_ACCESS: u32 = 0x0000_0400;

/// Open a task identity into the caller's process-local NT handle table.
/// Only identities in the current NT process are admitted until the native
/// process namespace gains a cross-process owner. # C: O(log N)
#[path = "nt_process_handles/next_thread.rs"]
mod next_thread;
#[path = "nt_process_handles/process_walk.rs"]
mod process_walk;

pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == syscall::nt::NtService::NtGetNextThread {
        return Some(next_thread::dispatch(call));
    }
    if call.service == syscall::nt::NtService::NtGetNextProcess { return Some(process_walk::next(call)); }
    if call.service == syscall::nt::NtService::NtSuspendProcess { return Some(process_walk::suspend_or_resume(call, true)); }
    if call.service == syscall::nt::NtService::NtResumeProcess { return Some(process_walk::suspend_or_resume(call, false)); }
    if call.service == syscall::nt::NtService::TerminateProcess {
        let (process, status) = match syscall::nt::decode_terminate(call) {
            Ok(values) => values,
            Err(_) => return Some(STATUS_INVALID_PARAMETER),
        };
        if process == u64::MAX { return None; }
        let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
        if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
        crate::wintrace::process_exit(u64::from(cur.tid), process, u64::from(status));
        if crate::nt_process_policy::terminates_other_threads_only(process) {
            terminate_other_threads(&cur, status);
            return Some(STATUS_SUCCESS);
        }
        let table = cur.thread_group.nt_handles();
        let target = match process_task(process, &table, PROCESS_TERMINATE) { Ok(target) => target, Err(status) => return Some(status) };
        let current_tgid = cur.tgid.load(core::sync::atomic::Ordering::Acquire);
        let target_tgid = target.tgid.load(core::sync::atomic::Ordering::Acquire);
        if crate::nt_process_policy::terminates_external_process(current_tgid, target_tgid) {
            // The named process is terminated, not the caller.
            sched::nt_exit::kill_process(&target.thread_group, status);
            return Some(STATUS_SUCCESS);
        }
        return Some(exit_current_process(&cur, status) as u64);
    }
    let object = match syscall::nt::decode_object(call) {
        Ok(object @ (NtObjectCall::OpenProcess { .. } | NtObjectCall::OpenThread { .. })) => object,
        _ => return None,
    };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let table = cur.thread_group.nt_handles();
    let (handle, desired_access, attributes, client_id, thread) = match object {
        NtObjectCall::OpenProcess { handle, desired_access, attributes, client_id } =>
            (handle, desired_access, attributes, client_id, false),
        NtObjectCall::OpenThread { handle, desired_access, attributes, client_id } =>
            (handle, desired_access, attributes, client_id, true),
        _ => return None,
    };
    let type_access = if thread { &crate::nt_access::THREAD } else { &crate::nt_access::PROCESS };
    // NT clears a valid output slot before resolving the client id. This
    // also ensures failed opens never expose a stale caller handle.
    if uaccess::put_user_u64(handle.as_u64(), 0).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
    if !valid_object_attributes(attributes) { return Some(STATUS_INVALID_PARAMETER); }
    let process_id = match uaccess::get_user_u64(client_id.as_u64()) { Ok(value) => value, Err(_) => return Some(STATUS_INVALID_PARAMETER) };
    let Some(thread_id_address) = client_id.as_u64().checked_add(8) else { return Some(STATUS_INVALID_PARAMETER); };
    let thread_id = match uaccess::get_user_u64(thread_id_address) { Ok(value) => value, Err(_) => return Some(STATUS_INVALID_PARAMETER) };
    if thread {
        if !crate::nt_process_policy::valid_thread_client_id(process_id, thread_id) {
            return Some(STATUS_INVALID_CID);
        }
    } else if !crate::nt_process_policy::valid_process_client_id(process_id, thread_id) {
        return Some(STATUS_INVALID_CID);
    }
    // A client id resolves while its object is referenced, past reap; a
    // thread id never names a process nor the reverse (`31f§4`).
    let object = if thread {
        let Some(task) = sched::nt_cid::lookup_thread(thread_id as u32) else { return Some(STATUS_INVALID_CID); };
        if !crate::nt_process_policy::thread_open_matches(process_id, sched::nt_cid::process_id(&task.thread_group)) {
            return Some(STATUS_INVALID_CID);
        }
        if !task.is_nt_personality() { return Some(STATUS_INVALID_CID); }
        sched::nt_object::thread_object(&task)
    } else {
        let Some(group) = sched::nt_cid::lookup_process(process_id as u32) else { return Some(STATUS_INVALID_CID); };
        let Some(object) = sched::nt_object::group_process_object(&group) else { return Some(STATUS_INVALID_CID); };
        if !object.task().is_some_and(|leader| leader.is_nt_personality()) { return Some(STATUS_INVALID_CID); }
        object
    };
    let sd = object.security().and_then(|cell| cell.get());
    let effective = || crate::nt_named_object::caller_subject(crate::nt_named_create::Acting::Effective);
    let access = match crate::nt_process_policy::process_granted_access(desired_access, type_access, sd.as_deref(), &effective) { Ok(access) => access, Err(status) => return Some(status) };
    let Some(native) = table.insert(object, access) else { return Some(STATUS_NO_MEMORY); };
    let _ = table.set_flags(native, crate::nt_named_create::handle_flags(attribute_word(attributes)));
    if uaccess::put_user_u64(handle.as_u64(), u64::from(native.raw())).is_err() {
        let _ = table.close(native);
        return Some(STATUS_ACCESS_VIOLATION);
    }
    Some(STATUS_SUCCESS)
}

/// Resolve one process handle to the canonical scheduler task it names.
/// # C: O(1)
pub(crate) fn process_task(raw: u64, table: &sched::nt_object::NtHandleTable, access: u32)
    -> Result<alloc::sync::Arc<sched::Task>, u64> {
    if raw > u32::MAX as u64 { return Err(STATUS_INVALID_HANDLE); }
    let handle = sched::nt_object::NtHandle::from_raw(raw as u32);
    let object = table.get_checked(handle, Some(sched::nt_object::NtObjectType::Process), access).map_err(|error| u64::from(error.status()))?;
    object.task().ok_or(STATUS_INVALID_HANDLE)
}

/// The address space one NT virtual-memory service acts on, and the process
/// it belongs to when that is not the caller's.
pub(crate) struct ProcessMemory { pub mm: alloc::sync::Arc<vmm::AddressSpace>, pub remote: Option<alloc::sync::Arc<sched::Task>> }

impl ProcessMemory {
    /// The task whose process receives this service's debug events. # C: O(1)
    pub fn event_task(&self, cur: &sched::Task) -> Option<alloc::sync::Arc<sched::Task>> {
        self.remote.clone().or_else(|| sched::registry::lookup(cur.tid))
    }
}

/// Resolve a process pseudo-handle or native handle, checked for `access`,
/// to the address space a virtual-memory service operates on: the caller's
/// own for its own process, the named process's otherwise
/// (`nt_process_policy::memory_target`). The returned reference pins that
/// address space against exit and exec for the whole service.
/// # C: O(1); # Lk: the target task's mm pin lock
pub(crate) fn process_memory(raw: u64, cur: &sched::Task, access: u32) -> Result<ProcessMemory, u64> {
    let caller = cur.clone_mm().ok_or(STATUS_INVALID_PARAMETER)?;
    let caller_process = cur.tgid.load(core::sync::atomic::Ordering::Acquire);
    let table = cur.thread_group.nt_handles();
    crate::nt_process_policy::memory_target(raw, caller_process, ProcessMemory { mm: caller, remote: None }, |raw| {
        let target = process_task(raw, table, access)?;
        let process = target.tgid.load(core::sync::atomic::Ordering::Acquire);
        let mm = target.clone_mm();
        Ok((process, mm.map(|mm| ProcessMemory { mm, remote: Some(target) })))
    })
}

/// The attributes word of an optional `OBJECT_ATTRIBUTES`. # C: O(1)
pub(crate) fn attribute_word(attributes: Option<syscall::UserPtr<u8>>) -> u32 {
    attributes.and_then(|record| uaccess::get_user_u32(record.as_u64() + crate::nt_object_name::ATTRIBUTES_ATTRIBUTES).ok()).unwrap_or(0)
}

pub(crate) fn valid_object_attributes(attributes: Option<syscall::UserPtr<u8>>) -> bool {
    let Some(attributes) = attributes else { return true; };
    let address = attributes.as_u64();
    let Ok(length) = uaccess::get_user_u32(address) else { return false; };
    length >= 48 && uaccess::get_user_u64(address + 8).ok() == Some(0)
        && uaccess::get_user_u64(address + 16).ok() == Some(0)
}

/// `NtTerminateProcess(0, code)`: record `code` on the process and every
/// thread, then kill every thread but the caller. # C: O(N_threads)
fn terminate_other_threads(cur: &sched::Task, code: u32) {
    sched::nt_exit::terminate_process(cur, code);
    let tgid = cur.tgid.load(core::sync::atomic::Ordering::Acquire);
    let members = sched::registry::thread_group_members(tgid);
    let tids: alloc::vec::Vec<u32> = members.iter().map(|task| task.tid).collect();
    for tid in crate::nt_process_policy::threads_to_kill(&tids, cur.tid) {
        if let Some(task) = members.iter().find(|task| task.tid == tid) { kill_other_thread(task, code); }
    }
}

/// Kill a thread other than the caller: a native thread takes its pending
/// termination at return to user; any other is sent Linux's forced-fatal
/// signal, which wakes a sleeping target. # C: O(1)
pub(crate) fn kill_other_thread(target: &alloc::sync::Arc<sched::Task>, code: u32) {
    if crate::nt_native_thread::request_termination(target, code) { return; }
    let info = sched::sigsend::fault_info(sched::signum::Signum::Sigkill as u32, 0, 0, 0);
    sched::live::force_sig_info_to_task(target, info, sched::sigsend::ForceMode::Exit);
}

/// Terminate the calling process with NT exit code `code`: every thread and
/// the process record the full code; the Linux exit keeps its low byte.
/// # C: O(N_threads)
pub(crate) fn exit_current_process(cur: &sched::Task, code: u32) -> i64 {
    sched::nt_exit::terminate_process(cur, code);
    crate::s060_exit::sys_exit_group(&syscall::SyscallArgs { a0: u64::from(code), a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 })
}
