//! Keyed-event services: create, open, wait and release.
//!
//! A keyed event holds no state. Both operations block until a caller in the
//! same process names the same key with the opposite operation, so a release
//! with no waiter sleeps exactly as a wait with no releaser does. A null
//! handle names the default rendezvous point every process shares, which is
//! what the runtime's own one-time initialisation uses.

use syscall::nt::NtCall;
#[cfg(target_os = "oxide-kernel")]
use syscall::nt::NtService;

pub const STATUS_SUCCESS: u64 = 0x0000_0000;
pub const STATUS_TIMEOUT: u64 = 0x0000_0102;
pub const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
pub const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub const STATUS_INVALID_PARAMETER_1: u64 = 0xc000_00ef;

#[cfg(test)]
pub use crate::nt_access::{KEYEDEVENT_ALL_ACCESS, KEYEDEVENT_WAIT, KEYEDEVENT_WAKE,
    STANDARD_RIGHTS_EXECUTE, GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE};

/// The right one keyed-event operation needs. # C: O(1)
pub const fn required_access(release: bool) -> u32 { crate::nt_access::keyed_event_access(release) }

/// A key is an address the caller formed, so its low bit is always clear. An
/// odd key is rejected as the first argument, not as a generic parameter.
/// # C: O(1)
pub fn key_status(key: u64) -> Option<u64> {
    if sched::nt_object::key_is_aligned(key) { None } else { Some(STATUS_INVALID_PARAMETER_1) }
}

/// The rendezvous point every process shares, named by a null handle.
#[cfg(any(target_os = "oxide-kernel", test))]
pub static DEFAULT_KEYED_EVENT: sched::nt_object::NtKeyedEvent = sched::nt_object::NtKeyedEvent::new();

/// Dispatch the four keyed-event services. # C: O(1) plus the rendezvous
#[cfg(target_os = "oxide-kernel")]
pub fn dispatch(call: NtCall) -> Option<u64> {
    match call.service {
        NtService::NtCreateKeyedEvent =>
            Some(create(call.args.a0, call.args.a1 as u32, call.args.a2, call.args.a3)),
        NtService::NtOpenKeyedEvent =>
            Some(open(call.args.a0, call.args.a1 as u32, call.args.a2)),
        NtService::NtWaitForKeyedEvent =>
            Some(rendezvous(call.args.a0, call.args.a1, call.args.a2, call.args.a3, false)),
        NtService::NtReleaseKeyedEvent =>
            Some(rendezvous(call.args.a0, call.args.a1, call.args.a2, call.args.a3, true)),
        _ => None,
    }
}

#[cfg(not(target_os = "oxide-kernel"))]
pub fn dispatch(_call: NtCall) -> Option<u64> { None }

#[cfg(target_os = "oxide-kernel")]
fn create(handle: u64, desired_access: u32, attributes: u64, flags: u64) -> u64 {
    // The published flags argument carries no defined bit; a set bit names a
    // behaviour this service does not implement, so it is refused rather than
    // silently ignored.
    if let Err(status) = crate::nt_named_object::clear_handle(handle) { return status; }
    if flags != 0 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    crate::nt_named_object::create(&table, attributes, handle, table.new_keyed_event(), desired_access)
}

#[cfg(target_os = "oxide-kernel")]
fn open(handle: u64, desired_access: u32, attributes: u64) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    crate::nt_named_object::open(&table, attributes, handle, sched::nt_object::NtObjectType::KeyedEvent, desired_access)
}

#[cfg(target_os = "oxide-kernel")]
fn rendezvous(handle: u64, key: u64, alertable: u64, timeout: u64, release: bool) -> u64 {
    if let Some(status) = key_status(key) { return status; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let event = if handle == 0 { None } else {
        if handle > u32::MAX as u64 { return STATUS_INVALID_HANDLE; }
        let table = cur.thread_group.nt_handles();
        let native = sched::nt_object::NtHandle::from_raw(handle as u32);
        let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::KeyedEvent), required_access(release)) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
        let Some(event) = object.keyed_event() else { return STATUS_INVALID_HANDLE; };
        Some(event)
    };
    let pointer = if timeout == 0 { None } else {
        match syscall::UserPtr::<i64>::new(timeout) { Ok(pointer) => Some(pointer), Err(_) => return STATUS_INVALID_PARAMETER }
    };
    let deadline = match crate::nt_wait::deadline(&cur, pointer) { Ok(deadline) => deadline, Err(status) => return status };
    let apc = crate::nt_wait_handles::alertable(alertable).then_some(&cur.nt_apc_queue);
    let process = cur.tgid.load(core::sync::atomic::Ordering::Acquire);
    // SAFETY: process context on a rendezvous point retained by this handle
    // or by the shared default, holding no lock a partner needs to pair.
    let outcome = unsafe {
        match event.as_deref() {
            Some(event) => event.rendezvous(process, key, release, deadline, timekeeper::monotonic_ns, apc),
            None => DEFAULT_KEYED_EVENT.rendezvous(process, key, release, deadline, timekeeper::monotonic_ns, apc),
        }
    };
    match outcome {
        sched::nt_object::KeyedOutcome::Paired => STATUS_SUCCESS,
        sched::nt_object::KeyedOutcome::TimedOut => STATUS_TIMEOUT,
        sched::nt_object::KeyedOutcome::Alerted => crate::nt_alert::STATUS_ALERTED,
        sched::nt_object::KeyedOutcome::UserApc => { cur.nt_apc_queue.request_delivery(); crate::nt_wait_handles::STATUS_USER_APC }
        // A Linux signal never ends the wait: the call is restarted.
        sched::nt_object::KeyedOutcome::Interrupted => syscall::restart::restart_nointr() as u64,
    }
}

#[cfg(test)]
#[path = "nt_keyed_event/tests.rs"]
mod tests;
