//! Native NT process/thread handle acquisition for the current NT process.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtObjectCall};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;
const STATUS_INVALID_CID: u64 = 0xc000_000b;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
pub(crate) const PROCESS_ALL_ACCESS: u32 = 0x001f_0fff;
pub(crate) const THREAD_ALL_ACCESS: u32 = 0x001f_03ff;
pub(crate) const SYNCHRONIZE: u32 = 0x0010_0000;
const PROCESS_TERMINATE: u32 = 0x0000_0001;
pub(crate) const PROCESS_CREATE_THREAD: u32 = 0x0000_0002;
pub(crate) const PROCESS_VM_OPERATION: u32 = 0x0000_0008;
pub(crate) const PROCESS_QUERY_INFORMATION_ACCESS: u32 = 0x0000_0400;

/// Open a task identity into the caller's process-local NT handle table.
/// Only identities in the current NT process are admitted until the native
/// process namespace gains a cross-process owner. # C: O(log N)
#[path = "nt_process_handles/next_thread.rs"]
mod next_thread;

pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == syscall::nt::NtService::NtGetNextThread {
        return Some(next_thread::dispatch(call));
    }
    if call.service == syscall::nt::NtService::TerminateProcess {
        let (process, status) = match syscall::nt::decode_terminate(call) {
            Ok(values) => values,
            Err(_) => return Some(STATUS_INVALID_PARAMETER),
        };
        if process == u64::MAX { return None; }
        let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
        if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
        let table = cur.thread_group.nt_handles();
        let Some(target) = process_task(process, &table, PROCESS_TERMINATE) else {
            return Some(STATUS_INVALID_HANDLE);
        };
        let current_tgid = cur.tgid.load(core::sync::atomic::Ordering::Acquire);
        let target_tgid = target.tgid.load(core::sync::atomic::Ordering::Acquire);
        if crate::nt_process_policy::terminates_external_process(current_tgid, target_tgid) {
            // Wine's server marks the named process for termination, rather
            // than applying the caller's exit path to the caller. Latch the
            // requested NT code first: the target's SIGKILL delivery then
            // enters the normal Linux group-exit path and inherits this code.
            target.thread_group.group_exit(
                crate::nt_process_policy::termination_exit_status(status));
            sched::live::send_sig_priv_group(
                &target, sched::signum::Signum::Sigkill as u32);
            return Some(STATUS_SUCCESS);
        }
        return Some(crate::s060_exit::sys_exit_group(&syscall::SyscallArgs {
            a0: status as u64, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0,
        }) as u64);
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
    if desired_access & !(if thread { THREAD_ALL_ACCESS } else { PROCESS_ALL_ACCESS }) != 0
        || !valid_object_attributes(attributes) { return Some(STATUS_INVALID_PARAMETER); }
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
    let task = if thread {
        sched::registry::lookup(thread_id as u32)
    } else {
        let Some(candidate) = sched::registry::lookup(process_id as u32) else {
            return Some(STATUS_INVALID_CID);
        };
        let leader_id = candidate.tgid.load(core::sync::atomic::Ordering::Acquire);
        sched::registry::lookup(leader_id).or(Some(candidate))
    };
    let Some(task) = task else { return Some(STATUS_INVALID_CID); };
    if thread && !crate::nt_process_policy::thread_belongs_to_process(
        process_id, task.tgid.load(core::sync::atomic::Ordering::Acquire)) {
        return Some(STATUS_INVALID_CID);
    }
    if !task.is_nt_personality() { return Some(STATUS_INVALID_CID); }
    let object = if thread { table.new_thread(task) } else { table.new_process(task) };
    let access = if thread { desired_access | SYNCHRONIZE } else {
        let Some(access) = crate::nt_process_policy::process_granted_access(desired_access, PROCESS_ALL_ACCESS, SYNCHRONIZE) else {
            return Some(STATUS_INVALID_PARAMETER);
        };
        access
    };
    let Some(native) = table.insert(object, access) else { return Some(STATUS_NO_MEMORY); };
    if uaccess::put_user_u64(handle.as_u64(), u64::from(native.raw())).is_err() {
        let _ = table.close(native);
        return Some(STATUS_INVALID_PARAMETER);
    }
    Some(STATUS_SUCCESS)
}

/// Resolve one process handle to the canonical scheduler task it names.
/// # C: O(1)
pub(crate) fn process_task(raw: u64, table: &sched::nt_object::NtHandleTable, access: u32)
    -> Option<alloc::sync::Arc<sched::Task>> {
    if raw > u32::MAX as u64 { return None; }
    let handle = sched::nt_object::NtHandle::from_raw(raw as u32);
    let object = table.get(handle, access)?;
    if object.kind() != sched::nt_object::NtObjectType::Process { return None; }
    object.task()
}

/// Validate a process pseudo-handle or native handle against one caller's
/// canonical process group. # C: O(1)
pub(crate) fn permits_current_process(raw: u64, cur: &sched::Task, access: u32) -> bool {
    if raw == u64::MAX { return true; }
    let table = cur.thread_group.nt_handles();
    let Some(target) = process_task(raw, table, access) else { return false; };
    target.tgid.load(core::sync::atomic::Ordering::Acquire)
        == cur.tgid.load(core::sync::atomic::Ordering::Acquire)
}

pub(crate) fn valid_object_attributes(attributes: Option<syscall::UserPtr<u8>>) -> bool {
    let Some(attributes) = attributes else { return true; };
    let address = attributes.as_u64();
    let Ok(length) = uaccess::get_user_u32(address) else { return false; };
    length >= 48 && uaccess::get_user_u64(address + 8).ok() == Some(0)
        && uaccess::get_user_u64(address + 16).ok() == Some(0)
}
