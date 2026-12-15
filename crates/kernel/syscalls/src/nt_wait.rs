//! Native waits through the one select owner: handle resolution in the
//! reference order, the select itself, and the restart of a wait a Linux
//! signal interrupted. Decisions live in `nt_wait_handles`.

#![cfg(target_os = "oxide-kernel")]

use alloc::{sync::Arc, vec::Vec};
use sched::nt_object::{NtObject, Select, SelectOp};
use crate::nt_wait_handles as decide;

const SYNCHRONIZE: u32 = 0x0010_0000;

/// Resolve every handle of a wait with `SYNCHRONIZE`, then require each
/// object to carry a sync: a bad handle fails first, a non-waitable object
/// after every handle resolved. # C: O(count)
pub(crate) fn resolve(cur: &sched::Task, raws: &[u32]) -> Result<Vec<Arc<NtObject>>, u64> {
    let mut objects = Vec::new();
    objects.try_reserve(raws.len()).map_err(|_| decide::STATUS_INVALID_HANDLE)?;
    for &raw in raws { objects.push(crate::nt_handle_obj::object(cur, raw, None, SYNCHRONIZE)?); }
    if objects.iter().any(|object| !sched::nt_object::waitable(object)) { return Err(decide::STATUS_OBJECT_TYPE_MISMATCH); }
    Ok(objects)
}

/// Read a user array of `count` handles. # C: O(count)
pub(crate) fn read_handles(handles: u64, count: u32) -> Result<Vec<u32>, u64> {
    (0..count).map(|index| {
        let address = decide::slot_address(handles, index).ok_or(crate::nt_dispatch::STATUS_INVALID_PARAMETER)?;
        uaccess::get_user_u64(address).map(|raw| raw as u32).map_err(|_| crate::nt_dispatch::STATUS_INVALID_PARAMETER)
    }).collect()
}

/// Read the legacy 32-bit handle array without applying the pointer-sized slot stride. # C: O(count)
pub(crate) fn read_handles32(handles: u64, count: u32) -> Result<Vec<u32>, u64> {
    (0..count).map(|index| {
        let address = handles.checked_add((index as u64).checked_mul(4).ok_or(crate::nt_dispatch::STATUS_INVALID_PARAMETER)?).ok_or(crate::nt_dispatch::STATUS_INVALID_PARAMETER)?;
        uaccess::get_user_u32(address).map_err(|_| crate::nt_dispatch::STATUS_INVALID_PARAMETER)
    }).collect()
}

/// The absolute deadline a wait's timeout argument names, resumed from the
/// restart record when this call re-enters an interrupted wait. # C: O(1)
pub(crate) fn deadline(cur: &sched::Task, timeout: Option<syscall::UserPtr<i64>>) -> Result<u64, u64> {
    let Some(pointer) = timeout else { return Ok(0); };
    let raw = uaccess::get_user_u64(pointer.as_u64()).map_err(|_| crate::nt_dispatch::STATUS_INVALID_PARAMETER)? as i64;
    let resumed = cur.nt_wait_restart.take_if(|record| decide::resumed_deadline(Some(record), pointer.as_u64(), raw).is_some());
    if let Some(record) = resumed { return Ok(record.deadline_ns); }
    crate::nt_dispatch::wait_deadline(timeout)
}

/// Run one select for `cur` and answer its service status. An interrupted
/// select records its deadline and returns the unconditional restart code,
/// so the signal is delivered and the same call re-enters. # Sleeps: yes
pub(crate) fn run(cur: &sched::Task, select: &mut Select, alertable: bool, timeout: Option<syscall::UserPtr<i64>>, deadline_ns: u64) -> u64 {
    // SAFETY: NT dispatch is process context holding no lock; the select owns
    // its object references and its own wait list.
    let outcome = unsafe { select.wait_dispatcher(deadline_ns, timekeeper::monotonic_ns, alertable.then_some(&cur.nt_apc_queue)) };
    if outcome == sched::nt_object::SelectOutcome::UserApc { cur.nt_apc_queue.request_delivery(); }
    match decide::outcome_status(outcome) {
        Some(status) => status,
        None => interrupted(cur, timeout, deadline_ns),
    }
}

/// A Linux signal interrupted a native wait: keep its deadline for the
/// re-entered call and return the unconditional restart code. # C: O(1)
pub(crate) fn interrupted(cur: &sched::Task, timeout: Option<syscall::UserPtr<i64>>, deadline_ns: u64) -> u64 {
    if let Some(pointer) = timeout {
        if let Ok(raw) = uaccess::get_user_u64(pointer.as_u64()) {
            cur.nt_wait_restart.save(sched::nt_wait_restart::Record { timeout: pointer.as_u64(), raw: raw as i64, deadline_ns });
        }
    }
    syscall::restart::restart_nointr() as u64
}

/// Wait on `objects` as one select. # Sleeps: yes
pub(crate) fn wait(cur: &sched::Task, objects: Vec<Arc<NtObject>>, op: SelectOp, alertable: bool, timeout: Option<syscall::UserPtr<i64>>) -> u64 {
    let deadline_ns = match deadline(cur, timeout) { Ok(deadline) => deadline, Err(status) => return status };
    let mut select = Select::new(objects, op, cur.tid as u64);
    run(cur, &mut select, alertable, timeout, deadline_ns)
}

/// Resolve a message wait's handle array as a wait does: every handle
/// readable, synchronizable and waitable, or the whole array fails. # C: O(count)
pub(crate) fn resolve_wait_objects(handles: u64, count: u32) -> Result<Vec<Arc<NtObject>>, ()> {
    let cur = sched::live::current().ok_or(())?;
    let raws = read_handles(handles, count).map_err(|_| ())?;
    resolve(&cur, &raws).map_err(|_| ())
}

/// A message wait's deadline: resumed from the restart record when this call
/// re-enters an interrupted one with the same timeout value, else
/// `computed`. # C: O(1)
pub(crate) fn message_deadline(cur: &sched::Task, timeout_ms: u32, computed: Option<u64>) -> Option<u64> {
    let key = crate::nt_wine_window::queue_raw::wait::RESTART_TIMEOUT_KEY;
    let resumed = cur.nt_wait_restart.take_if(|record| decide::resumed_deadline(Some(record), key, i64::from(timeout_ms)).is_some());
    resumed.map(|record| Some(record.deadline_ns)).unwrap_or(computed)
}

/// A Linux signal interrupted a message wait: keep its deadline for the
/// re-entered call and return the unconditional restart code. # C: O(1)
pub(crate) fn message_interrupted(cur: &sched::Task, timeout_ms: u32, deadline: Option<u64>) -> u64 {
    if let Some(deadline_ns) = deadline {
        let key = crate::nt_wine_window::queue_raw::wait::RESTART_TIMEOUT_KEY;
        cur.nt_wait_restart.save(sched::nt_wait_restart::Record { timeout: key, raw: i64::from(timeout_ms), deadline_ns });
    }
    syscall::restart::restart_nointr() as u64
}
