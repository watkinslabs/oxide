//! `NtQueryEvent`, `NtQuerySemaphore`, `NtQueryTimer` and `NtClearEvent`.
//!
//! Each query takes the basic class only (`STATUS_INVALID_INFO_CLASS`
//! otherwise), then the record length (`STATUS_INFO_LENGTH_MISMATCH`: exactly
//! 8 bytes for an event or semaphore, at least 16 for a timer), then the
//! handle with the type's query right. A timer reports the time remaining to
//! its `when` (0 once passed) and its reported state.

pub(crate) const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
pub(crate) const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;
/// The one information class each query answers.
pub(crate) const BASIC_INFORMATION: u32 = 0;
/// `EVENT_BASIC_INFORMATION` / `SEMAPHORE_BASIC_INFORMATION`: two `LONG`s.
pub(crate) const PAIR_INFORMATION_BYTES: u32 = 8;
/// `TIMER_BASIC_INFORMATION`: `LARGE_INTEGER` then `BOOLEAN`, padded.
pub(crate) const TIMER_INFORMATION_BYTES: u32 = 16;
/// `EVENT_TYPE`: `NotificationEvent` resets manually.
pub(crate) const NOTIFICATION_EVENT: u32 = 0;
pub(crate) const SYNCHRONIZATION_EVENT: u32 = 1;

/// Class, then length; `exact` requires the length, else it is a minimum. # C: O(1)
pub(crate) const fn admit(class: u32, length: u32, needed: u32, exact: bool) -> Option<u64> {
    if class != BASIC_INFORMATION { return Some(STATUS_INVALID_INFO_CLASS); }
    if (exact && length != needed) || length < needed { return Some(STATUS_INFO_LENGTH_MISMATCH); }
    None
}

/// Time remaining to a timer's `when` (positive: absolute system time;
/// negative: minus a monotonic time), in 100 ns ticks, never negative. # C: O(1)
pub(crate) const fn remaining(when: i64, system_ticks: i64, mono_ticks: i64) -> i64 {
    let (due, now) = if when > 0 { (when, system_ticks) } else { (when.saturating_neg(), mono_ticks) };
    if now > due { 0 } else { due - now }
}

#[cfg(target_os = "oxide-kernel")]
pub(crate) fn dispatch(call: syscall::nt::NtCall) -> Option<u64> {
    use syscall::nt::NtService;
    let a = call.args;
    match call.service {
        NtService::NtQueryEvent => Some(kernel::query_event(a.a0 as u32, a.a1 as u32, a.a2, a.a3 as u32, a.a4)),
        NtService::NtQuerySemaphore => Some(kernel::query_semaphore(a.a0 as u32, a.a1 as u32, a.a2, a.a3 as u32, a.a4)),
        NtService::NtQueryTimer => Some(kernel::query_timer(a.a0 as u32, a.a1 as u32, a.a2, a.a3 as u32, a.a4)),
        NtService::NtClearEvent => Some(kernel::clear_event(a.a0 as u32)),
        _ => None,
    }
}

#[cfg(target_os = "oxide-kernel")]
mod kernel {
    use super::*;
    use crate::nt_access::{EVENT_MODIFY_STATE, EVENT_QUERY_STATE, SEMAPHORE_QUERY_STATE, TIMER_QUERY_STATE};
    use sched::nt_object::{NtHandle, NtObject, NtObjectType};

    const STATUS_SUCCESS: u64 = 0;
    const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;

    fn object(raw: u32, kind: NtObjectType, access: u32) -> Result<alloc::sync::Arc<NtObject>, u64> {
        let cur = sched::live::current().ok_or(crate::nt_dispatch::STATUS_INVALID_PARAMETER)?;
        cur.thread_group.nt_handles().get_checked(NtHandle::from_raw(raw), Some(kind), access).map_err(|error| u64::from(error.status()))
    }

    fn reply(info: u64, bytes: &[u8], return_length: u64) -> u64 {
        if uaccess::copy_to_user(info, bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
        if return_length != 0 && uaccess::put_user_u32(return_length, bytes.len() as u32).is_err() { return STATUS_ACCESS_VIOLATION; }
        STATUS_SUCCESS
    }

    fn pair(first: u32, second: u32) -> [u8; 8] {
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&first.to_le_bytes());
        bytes[4..].copy_from_slice(&second.to_le_bytes());
        bytes
    }

    pub(super) fn query_event(raw: u32, class: u32, info: u64, length: u32, return_length: u64) -> u64 {
        if let Some(status) = admit(class, length, PAIR_INFORMATION_BYTES, true) { return status; }
        let object = match object(raw, NtObjectType::Event, EVENT_QUERY_STATE) { Ok(object) => object, Err(status) => return status };
        let Some(event) = object.event() else { return crate::nt_wait_handles::STATUS_OBJECT_TYPE_MISMATCH; };
        let kind = if event.is_manual_reset() { NOTIFICATION_EVENT } else { SYNCHRONIZATION_EVENT };
        reply(info, &pair(kind, event.is_signaled() as u32), return_length)
    }

    pub(super) fn query_semaphore(raw: u32, class: u32, info: u64, length: u32, return_length: u64) -> u64 {
        if let Some(status) = admit(class, length, PAIR_INFORMATION_BYTES, true) { return status; }
        let object = match object(raw, NtObjectType::Semaphore, SEMAPHORE_QUERY_STATE) { Ok(object) => object, Err(status) => return status };
        let Some(semaphore) = object.semaphore() else { return crate::nt_wait_handles::STATUS_OBJECT_TYPE_MISMATCH; };
        let (current, maximum) = semaphore.counts();
        reply(info, &pair(current, maximum), return_length)
    }

    pub(super) fn query_timer(raw: u32, class: u32, info: u64, length: u32, return_length: u64) -> u64 {
        if let Some(status) = admit(class, length, TIMER_INFORMATION_BYTES, false) { return status; }
        let object = match object(raw, NtObjectType::Timer, TIMER_QUERY_STATE) { Ok(object) => object, Err(status) => return status };
        let Some(timer) = object.timer() else { return crate::nt_wait_handles::STATUS_OBJECT_TYPE_MISMATCH; };
        let mono_ns = timekeeper::monotonic_ns();
        let state = timer.reported_at(mono_ns);
        let system_ticks = crate::nt_system_time::unix_ns_to_nt_100ns(timekeeper::realtime_ns()) as i64;
        let mut bytes = [0u8; TIMER_INFORMATION_BYTES as usize];
        bytes[..8].copy_from_slice(&remaining(timer.when(), system_ticks, (mono_ns / 100) as i64).to_le_bytes());
        bytes[8] = state as u8;
        reply(info, &bytes, return_length)
    }

    pub(super) fn clear_event(raw: u32) -> u64 {
        let object = match object(raw, NtObjectType::Event, EVENT_MODIFY_STATE) { Ok(object) => object, Err(status) => return status };
        let Some(event) = object.event() else { return crate::nt_wait_handles::STATUS_OBJECT_TYPE_MISMATCH; };
        event.reset();
        STATUS_SUCCESS
    }
}

#[cfg(test)]
#[path = "tests/nt_sync_query.rs"]
mod tests;
