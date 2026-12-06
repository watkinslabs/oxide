//! Timer-resolution services and `NtSetEventBoostPriority`.
//!
//! The scheduler tick runs at one fixed rate, so every resolution request is
//! already met: the current and finest resolution are both 1 ms and the
//! coarsest is the 1/64 s clock interrupt. A process only records whether it
//! holds a request, which decides the rescind status.

use syscall::nt::NtCall;
#[cfg(target_os = "oxide-kernel")]
use syscall::nt::NtService;

pub const STATUS_SUCCESS: u64 = 0;
pub const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
pub const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
/// A rescind by a process that holds no request.
pub const STATUS_TIMER_RESOLUTION_NOT_SET: u64 = 0xc000_0245;
/// Coarsest resolution, 100 ns units: the 1/64 s clock interrupt.
pub const MIN_RESOLUTION: u32 = 156_250;
/// Finest and current resolution, 100 ns units: 1 ms.
pub const MAX_RESOLUTION: u32 = 10_000;

/// `NtSetTimerResolution` after the current resolution is stored: a
/// rescind (`set` false) by a process holding no request is
/// `STATUS_TIMER_RESOLUTION_NOT_SET`; otherwise the process holds a request
/// exactly when `set`. Returns (status, request held after). # C: O(1)
pub const fn set_resolution(held: bool, set: bool) -> (u64, bool) {
    if !held && !set { return (STATUS_TIMER_RESOLUTION_NOT_SET, false); }
    (STATUS_SUCCESS, set)
}

/// Route the timer-resolution and boosted event-set services. # C: O(1)
#[cfg(target_os = "oxide-kernel")]
pub fn dispatch(call: NtCall) -> Option<u64> {
    if !matches!(call.service, NtService::NtQueryTimerResolution | NtService::NtSetTimerResolution | NtService::NtSetEventBoostPriority) { return None; }
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let a = call.args;
    Some(match call.service {
        // The current and finest values are stored before the coarsest.
        NtService::NtQueryTimerResolution => {
            if uaccess::put_user_u32(a.a2, MAX_RESOLUTION).is_err() || uaccess::put_user_u32(a.a1, MAX_RESOLUTION).is_err()
                || uaccess::put_user_u32(a.a0, MIN_RESOLUTION).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
            STATUS_SUCCESS
        }
        NtService::NtSetTimerResolution => {
            if uaccess::put_user_u32(a.a2, MAX_RESOLUTION).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
            let flag = &cur.thread_group.nt_timer_resolution_request;
            let (status, held) = set_resolution(flag.load(core::sync::atomic::Ordering::Acquire), crate::nt_obj_sig::boolean(a.a1));
            flag.store(held, core::sync::atomic::Ordering::Release);
            status
        }
        // A boosted set is a set that reports no previous state.
        _ => {
            let table = cur.thread_group.nt_handles();
            let Ok(raw) = u32::try_from(a.a0) else { return Some(crate::nt_named_create::STATUS_INVALID_HANDLE); };
            match table.get_checked(sched::nt_object::NtHandle::from_raw(raw), Some(sched::nt_object::NtObjectType::Event), crate::nt_access::EVENT_MODIFY_STATE) {
                Ok(object) => match object.event() { Some(event) => { event.set(); STATUS_SUCCESS } None => crate::nt_named_create::STATUS_INVALID_HANDLE },
                Err(error) => u64::from(error.status()),
            }
        }
    })
}

#[cfg(not(target_os = "oxide-kernel"))]
pub fn dispatch(_call: NtCall) -> Option<u64> { None }

#[cfg(test)]
mod tests {
    use super::*;

    /// A rescind without a held request fails; a request is held until
    /// rescinded, and re-requesting keeps it.
    #[test]
    fn a_rescind_needs_a_held_request() {
        assert_eq!(set_resolution(false, false), (STATUS_TIMER_RESOLUTION_NOT_SET, false));
        assert_eq!(set_resolution(false, true), (STATUS_SUCCESS, true));
        assert_eq!(set_resolution(true, true), (STATUS_SUCCESS, true));
        assert_eq!(set_resolution(true, false), (STATUS_SUCCESS, false));
        assert!(MAX_RESOLUTION <= MIN_RESOLUTION);
    }
}
