// Path-includable time helpers shared by ≥2 syscall handlers (docs/53 §0).
// Canonical realtime, boottime, and TAI ownership lives in `timekeeper`.

use core::sync::atomic::AtomicI32;
#[cfg(target_os = "oxide-kernel")]
use namespace_identity::NamespaceKind;
use namespace_identity::NamespaceRef;
use nscg::time_ns::{TimeNsClock, TimeNsError};
use syscall::errno::Errno;

pub(crate) const NS_PER_SEC: u64 = 1_000_000_000;
pub(crate) const USEC_PER_SEC: u64 = 1_000_000;
pub(crate) const NSEC_PER_USEC: u64 = 1_000;
pub(crate) const TIMEVAL_SIZE: u64 = 16;
pub(crate) const TIMEZONE_SIZE: u64 = 8;
pub(crate) const TZ_MINUTESWEST_LIMIT: i32 = 15 * 60;

// Clock ids and the per-clock callback tables have exactly one owner,
// `sched::posix_clock` (Linux `posix_clocks[]`); these are the `u64` views for
// the raw syscall register.
pub(crate) use sched::posix_clock::ClockSpec;

/// Decode the raw `clockid_t` register — `clock_policy::classify` by another
/// name, kept local so this file stays usable as a standalone `#[path]` module
/// in the differential-conformance harness.
#[inline]
pub(crate) fn classify(clk_id: u64) -> Result<ClockSpec, Errno> {
    sched::posix_clock::classify_clock(clk_id as i32).map_err(|_| Errno::Einval)
}

pub(crate) const CLOCK_REALTIME:           u64 = sched::posix_clock::CLOCK_REALTIME as u64;
pub(crate) const CLOCK_MONOTONIC:          u64 = sched::posix_clock::CLOCK_MONOTONIC as u64;
// The two CPU-clock ids reach the kernel paths through `classify`, never as a
// named u64 here; only this file's namespace tests spell them out.
#[cfg(test)]
pub(crate) const CLOCK_PROCESS_CPUTIME_ID: u64 = sched::posix_clock::CLOCK_PROCESS_CPUTIME_ID as u64;
#[cfg(test)]
pub(crate) const CLOCK_THREAD_CPUTIME_ID:  u64 = sched::posix_clock::CLOCK_THREAD_CPUTIME_ID as u64;
pub(crate) const CLOCK_MONOTONIC_RAW:      u64 = sched::posix_clock::CLOCK_MONOTONIC_RAW as u64;
pub(crate) const CLOCK_REALTIME_COARSE:    u64 = sched::posix_clock::CLOCK_REALTIME_COARSE as u64;
pub(crate) const CLOCK_MONOTONIC_COARSE:   u64 = sched::posix_clock::CLOCK_MONOTONIC_COARSE as u64;
pub(crate) const CLOCK_BOOTTIME:           u64 = sched::posix_clock::CLOCK_BOOTTIME as u64;
pub(crate) const CLOCK_REALTIME_ALARM:     u64 = sched::posix_clock::CLOCK_REALTIME_ALARM as u64;
pub(crate) const CLOCK_BOOTTIME_ALARM:     u64 = sched::posix_clock::CLOCK_BOOTTIME_ALARM as u64;
pub(crate) const CLOCK_TAI:                u64 = sched::posix_clock::CLOCK_TAI as u64;


pub(crate) static TZ_MINUTESWEST: AtomicI32 = AtomicI32::new(0);
pub(crate) static TZ_DSTTIME:     AtomicI32 = AtomicI32::new(0);

/// VFS/filesystem view of the canonical `settimeofday` timezone state.
/// # C: O(1)
pub(crate) fn timezone_minuteswest() -> i32 {
    use core::sync::atomic::Ordering;
    TZ_MINUTESWEST.load(Ordering::Acquire)
}

/// Initialise CLOCK_REALTIME from the hardware RTC at boot (Linux reads the
/// persistent clock in `timekeeping_init`). Without this the wall clock is
/// 1970 until settimeofday, so PAM/shadow account checks see accounts as
/// "password changed in the future" and reject the greeter session; TLS,
/// systemd timers and file mtimes are all wrong too. Boot, once, after the
/// monotonic timer is up.
/// # C: O(1)
pub fn init_wall_clock_from_rtc() {
    #[cfg(target_os = "oxide-kernel")]
    if let Some(rtc_ns) = timekeeper::suspend::persistent_clock_ns() {
        timekeeper::seed_realtime(rtc_ns);
    }
}

/// # C: O(1)
#[inline]
pub(crate) fn monotonic_ns() -> u64 {
    timekeeper::monotonic_ns()
}

/// # C: O(1)
#[inline]
pub(crate) fn realtime_ns() -> u64 { timekeeper::realtime_ns() }

/// Pick the native clock provider for a POSIX `clk_id`.
/// # C: O(1)
#[inline]
pub(crate) fn ns_for_clock(clk_id: u64) -> u64 {
    match clk_id {
        CLOCK_REALTIME | CLOCK_REALTIME_ALARM => realtime_ns(),
        CLOCK_REALTIME_COARSE => timekeeper::coarse_realtime_ns(),
        CLOCK_BOOTTIME | CLOCK_BOOTTIME_ALARM => timekeeper::boottime_ns(),
        CLOCK_TAI => timekeeper::tai_ns(),
        _ => monotonic_ns(),
    }
}

#[inline]
fn display_namespace_clock(clk_id: u64) -> Option<TimeNsClock> {
    match clk_id {
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE =>
            Some(TimeNsClock::Monotonic),
        CLOCK_BOOTTIME | CLOCK_BOOTTIME_ALARM => Some(TimeNsClock::Boottime),
        _ => None,
    }
}

#[inline]
fn deadline_namespace_clock(clk_id: u64) -> Option<TimeNsClock> {
    match clk_id {
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_COARSE => Some(TimeNsClock::Monotonic),
        CLOCK_BOOTTIME | CLOCK_BOOTTIME_ALARM => Some(TimeNsClock::Boottime),
        _ => None,
    }
}

/// Apply one exact TIME owner's offset to clocks virtualized by Linux time namespaces.
/// # C: O(log N)
#[inline]
pub(crate) fn namespace_clock_ns(owner: &NamespaceRef, clk_id: u64, host_ns: u64)
    -> Result<u64, TimeNsError>
{
    match display_namespace_clock(clk_id) {
        Some(clock) => nscg::time_ns::apply_display_offset(owner, clock, host_ns),
        None => Ok(host_ns),
    }
}

/// Convert one absolute namespace-relative clock value into its host clock domain.
/// # C: O(log N)
#[inline]
pub(crate) fn namespace_absolute_to_host(owner: &NamespaceRef, clk_id: u64, user_ns: u64)
    -> Result<u64, TimeNsError>
{
    match deadline_namespace_clock(clk_id) {
        Some(clock) => nscg::time_ns::absolute_to_host(owner, clock, user_ns),
        None => Ok(user_ns),
    }
}

/// Convert only absolute sleep targets; relative durations stay in duration space.
/// # C: O(log N) when absolute, O(1) when relative
#[inline]
pub(crate) fn namespace_sleep_target_to_host(owner: &NamespaceRef, clk_id: u64,
    absolute: bool, user_ns: u64) -> Result<u64, TimeNsError>
{
    if !absolute { return Ok(user_ns); }
    namespace_absolute_to_host(owner, clk_id, user_ns)
}

#[cfg(target_os = "oxide-kernel")]
fn current_time_namespace() -> Option<NamespaceRef> {
    sched::live::current()?.namespace_owner(NamespaceKind::Time)
}

/// Read a clock as visible in the current task's TIME namespace, `k_clock`
/// `clock_get_timespec` dispatch. CPU clocks (both the static
/// PROCESS/THREAD_CPUTIME_ID ids and the negative `clock_getcpuclockid(2)`
/// encodings) resolve their target through the timer subsystem, which owns the
/// canonical cumulative accounting — a private registry scan would miss
/// already-reaped threads and make the process clock run backwards.
/// # C: O(N_tasks)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn current_ns_for_clock(clk_id: u64) -> Result<u64, Errno> {
    let clock = classify(clk_id)?;
    let host_ns = match clock {
        // `pc_clock_gettime` resolves the encoded fd through `get_clock_desc`,
        // which is EINVAL until a `posix_clock` character device exists.
        ClockSpec::Dynamic => return Err(Errno::Einval),
        ClockSpec::CpuEncoded { .. } => {
            let current = sched::live::current().ok_or(Errno::Einval)?;
            sched::timers::cpu_clock_sample_ns(current, clock).ok_or(Errno::Einval)?
        }
        _ => ns_for_clock(clk_id),
    };
    match current_time_namespace() {
        Some(owner) => namespace_clock_ns(&owner, clk_id, host_ns).map_err(|_| Errno::Einval),
        None => Ok(host_ns),
    }
}

/// Convert a current task's absolute clock value into the host clock domain.
/// # C: O(log N)
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn current_sleep_target_to_host(clk_id: u64, absolute: bool, user_ns: u64)
    -> Result<u64, TimeNsError>
{
    match current_time_namespace() {
        Some(owner) => namespace_sleep_target_to_host(&owner, clk_id, absolute, user_ns),
        None => Ok(user_ns),
    }
}

/// Whether this is one of the static `posix_clocks[]` slots — the surface
/// futex/`clock_nanosleep` accept. Negative CPU/CLOCKFD encodings decode fine
/// but are not static ids.
/// # C: O(1)
#[allow(dead_code)]
#[inline]
pub(crate) fn clock_id_known(clk_id: u64) -> bool {
    clk_id <= i32::MAX as u64 && classify(clk_id).is_ok()
}

/// Whether Linux provides a `k_clock::nsleep` backend for this clock id.
/// # C: O(1)
#[inline]
pub(crate) fn clock_nanosleep_supported(clk_id: u64) -> bool {
    match classify(clk_id) {
        Ok(clock) => sched::posix_clock::nsleep_supported(clock),
        Err(_) => false,
    }
}

/// Whether this clock can wake a suspended system and requires CAP_WAKE_ALARM.
/// # C: O(1)
#[inline]
pub(crate) fn clock_is_alarm(clk_id: u64) -> bool {
    matches!(classify(clk_id), Ok(clock) if sched::posix_clock::needs_wake_alarm(clock))
}

/// Wire size of `struct timespec`: two 64-bit fields, `tv_sec` then `tv_nsec`.
pub(crate) const TIMESPEC_BYTES: usize = 16;

/// Decode a `struct timespec` from its wire bytes. Split from the copy so the
/// layout is provable without a user address space.
/// # C: O(1)
#[inline]
pub(crate) fn decode_timespec(raw: &[u8; TIMESPEC_BYTES]) -> (i64, i64) {
    let sec = i64::from_ne_bytes(raw[..8].try_into().expect("8 of 16"));
    let nsec = i64::from_ne_bytes(raw[8..].try_into().expect("8 of 16"));
    (sec, nsec)
}
