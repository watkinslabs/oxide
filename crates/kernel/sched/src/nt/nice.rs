//! The one projection from native priority onto the fair class (`13a§8`).
//!
//! Native threads are ordinary fair tasks. Their weight comes from a nice value
//! derived from the native level; no native level selects another class.

/// Lowest level of the native realtime band.
pub const LOW_REALTIME_PRIORITY: u8 = 16;
/// Lowest valid native thread level.
pub const LOWEST_PRIORITY: u8 = 1;
/// Highest native level in the application band.
pub const HIGHEST_APP_PRIORITY: u8 = LOW_REALTIME_PRIORITY - 1;
/// Native levels spanned by the application band minus one: the mapping divisor.
const APP_BAND_STEPS: i32 = (HIGHEST_APP_PRIORITY - LOWEST_PRIORITY) as i32;
/// Symmetric nice range used when `nice -20` itself is permitted; `-20` stays
/// with the user.
const PRIVILEGED_LIMIT: u8 = 19;
/// Nice reach of an unlimited or 40-unit `RLIMIT_NICE` without that permission.
const RLIMIT_FULL_LIMIT: u8 = 20;
/// `RLIMIT_NICE` units that permit `nice -20` (`nice_to_rlimit(-20)`).
const RLIMIT_NICE_FULL: u64 = 40;
/// `RLIMIT_NICE` units equal to nice 0 (`nice_to_rlimit(0) - 1`).
const RLIMIT_NICE_ZERO: u64 = 20;

/// Native current priority: the level, plus one for the process's first thread
/// unless boosting is disabled, capped below the realtime band. Realtime levels
/// are reported unchanged. # C: O(1)
pub const fn effective_priority(level: u8, boost_disabled: bool, first_thread: bool) -> u8 {
    if boost_disabled || level >= LOW_REALTIME_PRIORITY { return level; }
    let level = if first_thread { level + 1 } else { level };
    if level > HIGHEST_APP_PRIORITY { HIGHEST_APP_PRIORITY } else { level }
}

/// Symmetric nice reach `L` the native mapping may use for a task: `[-L, L]`.
/// `0` disables the mapping and leaves the task's nice untouched.
///
/// Mirrors the permission `setpriority(2)` applies: holding `CAP_SYS_NICE`, or
/// an `RLIMIT_NICE` soft limit admitting nice -20, gives 19; otherwise the hard
/// limit decides (a process may raise its soft limit to it), giving `hard - 20`
/// for hard limits 21..=40 and 20 for an unlimited one. # C: O(1)
pub const fn nice_limit(cap_sys_nice: bool, rlim_cur: u64, rlim_max: u64) -> u8 {
    if cap_sys_nice || rlim_cur >= RLIMIT_NICE_FULL { return PRIVILEGED_LIMIT; }
    if rlim_max == crate::rlimit::INFINITY { return RLIMIT_FULL_LIMIT; }
    if rlim_max > RLIMIT_NICE_ZERO && rlim_max <= RLIMIT_NICE_FULL {
        return (rlim_max - RLIMIT_NICE_ZERO) as u8;
    }
    0
}

/// Nice for an effective native priority under reach `limit`. The application
/// band `1..=15` spreads linearly from `+limit` to `-limit`; realtime levels
/// take the top of that band. `None` when `limit` is 0. # C: O(1)
pub const fn nice_for(effective: u8, limit: u8) -> Option<i8> {
    if limit == 0 { return None; }
    let level = if effective >= LOW_REALTIME_PRIORITY { HIGHEST_APP_PRIORITY }
        else if effective < LOWEST_PRIORITY { LOWEST_PRIORITY } else { effective };
    let limit = limit as i32;
    let span = (level - LOWEST_PRIORITY) as i32 * 2 * limit / APP_BAND_STEPS;
    Some((limit - span) as i8)
}

/// Nice the task's own permission admits for its current native priority. # C: O(1)
pub(crate) fn task_nice(task: &crate::Task, state: super::NtSchedSnapshot, first_thread: bool)
    -> Option<i8> {
    let (cur, max) = task.rlimit(crate::rlimit::rlim::NICE);
    let limit = nice_limit(task.has_cap(crate::task::cap::SYS_NICE), cur, max);
    nice_for(state.current_priority(first_thread), limit)
}
