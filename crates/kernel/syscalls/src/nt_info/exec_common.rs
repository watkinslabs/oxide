//! Kernel-side plumbing the information-service executors share: caller
//! admission, handle resolution to scheduler tasks, and the record transfer.

extern crate alloc;

use alloc::sync::Arc;
use sched::nt_object::{NtHandle, NtHandleTable, NtObjectType};
use sched::Task;

use super::contract::Decision;
use super::handle::{admit, Kind, Named, CURRENT_PROCESS, CURRENT_THREAD};
use super::status::{ACCESS_VIOLATION, INVALID_HANDLE, INVALID_PARAMETER};

/// The calling task when it runs the NT personality. # C: O(1)
pub fn caller() -> Result<&'static Task, u64> {
    let cur = sched::live::current().ok_or(INVALID_PARAMETER)?;
    if cur.is_nt_personality() { Ok(cur) } else { Err(INVALID_PARAMETER) }
}

fn named(table: &NtHandleTable, raw: u64) -> Named {
    match raw {
        CURRENT_PROCESS => return Named::CurrentProcess,
        CURRENT_THREAD => return Named::CurrentThread,
        _ => {}
    }
    if raw > u32::MAX as u64 { return Named::Missing; }
    let handle = NtHandle::from_raw(raw as u32);
    let (Some(granted), Some(object)) = (table.access(handle), table.get(handle, 0)) else { return Named::Missing; };
    let kind = match object.kind() { NtObjectType::Process => Kind::Process, NtObjectType::Thread => Kind::Thread, _ => Kind::Other };
    Named::Entry { kind, granted }
}

fn object_task(table: &NtHandleTable, raw: u64) -> Option<Arc<Task>> {
    table.get(NtHandle::from_raw(raw as u32), 0)?.task()
}

/// The thread-group leader the process handle names. # C: O(handles)
pub fn process(cur: &Task, raw: u64, access: u32) -> Result<Arc<Task>, u64> {
    let table = cur.thread_group.nt_handles();
    admit(Kind::Process, named(table, raw), access)?;
    let task = if raw == CURRENT_PROCESS {
        cur.thread_group.leader_task().or_else(|| sched::registry::lookup(cur.tid))
    } else { object_task(table, raw) };
    let task = task.ok_or(INVALID_HANDLE)?;
    Ok(task.thread_group.leader_task().unwrap_or(task))
}

/// The thread the thread handle names. # C: O(handles)
pub fn thread(cur: &Task, raw: u64, access: u32) -> Result<Arc<Task>, u64> {
    let table = cur.thread_group.nt_handles();
    admit(Kind::Thread, named(table, raw), access)?;
    let task = if raw == CURRENT_THREAD { sched::registry::lookup(cur.tid) } else { object_task(table, raw) };
    task.ok_or(INVALID_HANDLE)
}

/// Write the decided record prefix and the reported length; a fault on
/// either output is an access violation. # C: O(bytes)
pub fn finish(decision: Decision, info: u64, ret_len: u64, record: &[u8]) -> u64 {
    if let Some(bytes) = decision.transfer {
        let bytes = (bytes as usize).min(record.len());
        if bytes != 0 && uaccess::copy_to_user(info, &record[..bytes]).is_err() { return ACCESS_VIOLATION; }
    }
    report(ret_len, decision.reported, decision.status)
}

/// Write `reported` through the optional return-length output. # C: O(1)
pub fn report(ret_len: u64, reported: Option<u32>, status: u64) -> u64 {
    match reported {
        Some(value) if ret_len != 0 => {
            if uaccess::put_user_u32(ret_len, value).is_err() { ACCESS_VIOLATION } else { status }
        }
        _ => status,
    }
}

/// Read `bytes` of a caller record. # C: O(bytes)
pub fn read(info: u64, bytes: usize) -> Result<alloc::vec::Vec<u8>, u64> {
    let mut out = alloc::vec![0u8; bytes];
    if bytes != 0 && uaccess::copy_from_user(&mut out, info).is_err() { return Err(ACCESS_VIOLATION); }
    Ok(out)
}

/// Absolute NT time of a host boot-clock instant. # C: O(1)
pub fn nt_time_of_boottime(boottime_ns: u64) -> u64 {
    let boot_realtime = timekeeper::realtime_ns().saturating_sub(timekeeper::boottime_ns());
    crate::nt_system_time::unix_ns_to_nt_100ns(boot_realtime.saturating_add(boottime_ns))
}

/// Active processor mask. # C: O(1)
pub fn system_affinity() -> u64 {
    let online = cpu::smp::online_cpumask().low_word();
    if online == 0 { 1 } else { online }
}

/// Cycle-counter frequency in Hz. # C: O(1)
pub fn counter_hz() -> u64 {
    #[cfg(target_arch = "x86_64")]
    { hal_x86_64::tsc_khz() as u64 * 1000 }
    #[cfg(target_arch = "aarch64")]
    { hal_aarch64::cntfrq_khz() as u64 * 1000 }
}

/// Every live thread of one process, leader first. # C: O(tasks)
pub fn threads_of(leader: &Task) -> alloc::vec::Vec<Arc<Task>> {
    sched::registry::thread_group(leader.tgid.load(core::sync::atomic::Ordering::Acquire))
        .into_iter().filter(|task| task.nt_teb() != 0).collect()
}

/// The parent process id a process reports: the NT client id of the process
/// an NT creation named as its parent, else of its creating task's process
/// when that is an NT process, else 0 (`31f§4`). # C: O(log N_tasks)
pub(crate) fn parent_id(task: &Task) -> u32 {
    let native = sched::registry::lookup(task.parent_tid.load(core::sync::atomic::Ordering::Acquire))
        .filter(|parent| parent.is_nt_personality())
        .map_or(0, |parent| sched::nt_cid::process_id(&parent.thread_group));
    crate::nt_process_parent::reported_parent(task.thread_group.nt_parent_pid.load(core::sync::atomic::Ordering::Acquire), native)
}
