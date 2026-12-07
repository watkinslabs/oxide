use core::sync::atomic::Ordering;

use syscall::errno::Errno;
use syscall::SyscallArgs;

use crate::posix_clock;
use crate::timer_model::{arm_domain, ClockError, Notify, PosixTimer};
use crate::Task;

use super::{backend, clock, runtime, sigevent, slots, uapi};

fn err(errno: Errno) -> i64 { -(errno.as_i32() as i64) }

fn current() -> Result<&'static Task, i64> { crate::live::current().ok_or(err(Errno::Esrch)) }

fn clock_error(error: ClockError) -> i64 {
    match error {
        ClockError::Invalid => err(Errno::Einval),
        ClockError::Unsupported => err(Errno::Eopnotsupp),
    }
}

/// ABI `timer_t` validation performed before timer ownership or locking.
fn timer_id(raw: u64) -> Result<usize, i64> {
    let id = raw as i32;
    if id < 0 { return Err(err(Errno::Einval)); }
    Ok(id as usize)
}

/// `lock_timer()` — an id naming no timer of this process is EINVAL.
fn lookup(slots: &mut slots::TimerTable, id: usize) -> Result<(usize, &mut PosixTimer), i64> {
    slots.get_mut(id).map(|t| (id, t)).ok_or(err(Errno::Einval))
}

fn thread_id_target(current: &Task, tid: i32) -> Option<u32> {
    if tid <= 0 { return None; }
    let ns = current.namespace_owner(namespace_identity::NamespaceKind::Pid)
        .unwrap_or_else(|| namespace_identity::initial(namespace_identity::NamespaceKind::Pid));
    let task = crate::registry::lookup_in_namespace(&ns, tid as u32)?;
    (task.tgid.load(Ordering::Acquire) == current.tgid.load(Ordering::Acquire)).then_some(task.tid)
}

fn notification(event: Option<sigevent::Sigevent>, current: &Task, id: usize)
    -> Result<Notify, i64>
{
    sigevent::notify_for(event, id, |tid| thread_id_target(current, tid)).map_err(err)
}

/// Linux `sigqueue_alloc` at `timer_create` time: a POSIX timer owns its
/// `struct sigqueue` from creation so expiry — which runs from a timer
/// interrupt here — never allocates. The reservation must land on the SAME set
/// the expiry posts to, or the IRQ producer allocates after all:
/// `SIGEV_THREAD_ID` posts to the named thread's private set, everything else
/// to the process' shared set.
/// # C: O(RT_QUEUE_CAP)
fn reserve_notification(notify: Notify, owner: &Task, slots: &mut slots::TimerTable) -> Result<(), i64> {
    let Notify::Signal { signo, target_tid, .. } = notify else { return Ok(()) };
    let count = 1 + slots.iter_mut().filter(|(_, timer)| matches!(timer.notify,
        Notify::Signal { signo: sig, target_tid: tid, .. } if sig == signo && tid == target_tid)).count();
    let ok = if target_tid == 0 {
        owner.thread_group.reserve_timers(signo, count)
    } else {
        let target = crate::registry::lookup(target_tid).ok_or(err(Errno::Einval))?;
        crate::sigqueue::reserve_timers(&target.sigqueue, signo, count)
    };
    if ok { Ok(()) } else { Err(err(Errno::Eagain)) }
}

/// Linux timer_create work function. # C: O(N_tasks + N_timers + (1 + collisions) log N_timers)
pub fn sys_timer_create(args: &SyscallArgs) -> i64 {
    // The sigevent copy happens in the syscall wrapper, BEFORE do_timer_create
    // classifies the clock: a bad sigevent pointer is EFAULT even for a
    // nonsense clock id.
    let event = if args.a1 == 0 { None } else {
        match uapi::read_sigevent(args.a1) { Ok(event) => Some(event), Err(error) => return error }
    };
    let clock = match posix_clock::classify_clock(args.a0 as i32) {
        Ok(clock) => clock,
        Err(error) => return clock_error(error),
    };
    // `!kc->timer_create` is EOPNOTSUPP, not EINVAL.
    if let Err(error) = posix_clock::timer_creatable(clock) { return clock_error(error); }
    let current = match current() { Ok(current) => current, Err(error) => return error };
    // `prctl(PR_TIMER_CREATE_RESTORE_IDS)`: while armed, the `timer_t __user *`
    // OUT parameter is read as an IN parameter naming the id the caller wants
    // this timer to get. The read and its 0..INT_MAX validity test happen
    // BEFORE any timer state is allocated, so a checkpoint restoring a bad id
    // leaves nothing behind.
    let req_id = if current.thread_group.timer_create_restore_ids.load(Ordering::Acquire) {
        let raw = match uapi::read_timer_id(args.a2) { Ok(raw) => raw, Err(error) => return error };
        match crate::prctl::timer_ids::valid_requested_id(raw) {
            Ok(id) => Some(id),
            Err(errno) => return err(errno),
        }
    } else { None };
    let owner = clock::timer_owner(current);
    let _guard = backend::lock();
    // SAFETY: STATE serializes all process-wide POSIX timer slot access.
    let slots = unsafe { &mut *current.thread_group.posix_timers.get() };
    let id = match slots.reserve(req_id) { Ok(id) => id, Err(errno) => return err(errno) };
    let notify = match notification(event, current, id) {
        Ok(notify) => notify, Err(error) => return error,
    };
    // The id copy-out precedes any state the timer owns, so an EFAULT here
    // cannot leak an rt-signal reservation on a timer that was never created.
    if let Err(error) = uapi::write_timer_id(args.a2, id as i32) { return error; }
    // `alarm_timer_create()` gates the RTC-wakeup clocks on CAP_WAKE_ALARM.
    if posix_clock::needs_wake_alarm(clock) && !current.has_cap(crate::cap::WAKE_ALARM) {
        return err(Errno::Eperm);
    }
    // `posix_cpu_timer_create()` validates the encoded CPU target.
    let clock = match clock::resolve_clock(current, clock, false) {
        Some(clock) => clock,
        None => return err(Errno::Einval),
    };
    if let Err(e) = reserve_notification(notify, owner.task(), slots) { return e; }
    slots.insert(id, PosixTimer::allocate(clock, notify));
    0
}

/// Linux timer_settime work function. # C: O(log N + wall queue update)
pub fn sys_timer_settime(args: &SyscallArgs) -> i64 {
    if args.a2 == 0 { return err(Errno::Einval); }
    let new = match uapi::read_itimerspec(args.a2) { Ok(new) => new, Err(error) => return error };
    let id = match timer_id(args.a0) { Ok(id) => id, Err(error) => return error };
    let current = match current() { Ok(current) => current, Err(error) => return error };
    let owner = clock::timer_owner(current);
    let mut guard = backend::lock();
    // SAFETY: STATE serializes all process-wide POSIX timer slot access.
    let slots = unsafe { &mut *current.thread_group.posix_timers.get() };
    let (id, timer) = match lookup(slots, id) { Ok(t) => t, Err(error) => return error };
    let old = runtime::setting(timer, id, owner.task());
    let absolute = args.a1 & uapi::TIMER_ABSTIME != 0;
    let domain = arm_domain(timer.clock, absolute);
    let deadline = if new.value_ns == 0 {
        0
    } else if absolute {
        match clock::absolute_deadline(current, timer.clock, new.value_ns) {
            Some(deadline) => deadline, None => return err(Errno::Einval),
        }
    } else {
        match clock::now_ns(domain) {
            Some(now) => now.saturating_add(new.value_ns).max(1),
            None => return err(Errno::Einval),
        }
    };
    timer.set(domain, deadline, new.interval_ns);
    runtime::sync_wall_locked(&mut guard, owner.task().tid, id, timer, owner.weak());
    drop(guard);
    runtime::reprogram_posix_timers();
    if args.a3 != 0 {
        if let Err(error) = uapi::write_itimerspec(args.a3, old) { return error; }
    }
    0
}

/// Linux timer_gettime work function. # C: O(log N + wall queue update)
pub fn sys_timer_gettime(args: &SyscallArgs) -> i64 {
    let id = match timer_id(args.a0) { Ok(id) => id, Err(error) => return error };
    let current = match current() { Ok(current) => current, Err(error) => return error };
    let owner = clock::timer_owner(current);
    let mut guard = backend::lock();
    // SAFETY: STATE serializes all process-wide POSIX timer slot access.
    let slots = unsafe { &mut *current.thread_group.posix_timers.get() };
    let (id, timer) = match lookup(slots, id) { Ok(t) => t, Err(error) => return error };
    let setting = runtime::setting(timer, id, owner.task());
    runtime::sync_wall_locked(&mut guard, owner.task().tid, id, timer, owner.weak());
    drop(guard);
    runtime::reprogram_posix_timers();
    match uapi::write_itimerspec(args.a1, setting) {
        Ok(()) => 0, Err(error) => error,
    }
}

/// Linux timer_getoverrun cached last-delivered read. # C: O(log N + wall queue update)
pub fn sys_timer_getoverrun(args: &SyscallArgs) -> i64 {
    let id = match timer_id(args.a0) { Ok(id) => id, Err(error) => return error };
    let current = match current() { Ok(current) => current, Err(error) => return error };
    let owner = clock::timer_owner(current);
    let mut guard = backend::lock();
    // SAFETY: STATE serializes all process-wide POSIX timer slot access.
    let slots = unsafe { &mut *current.thread_group.posix_timers.get() };
    let (id, timer) = match lookup(slots, id) { Ok(t) => t, Err(error) => return error };
    let overrun = runtime::overrun(timer, id, owner.task());
    runtime::sync_wall_locked(&mut guard, owner.task().tid, id, timer, owner.weak());
    drop(guard);
    runtime::reprogram_posix_timers();
    overrun
}

/// Linux timer_delete work function. # C: O(N + wall queue update)
pub fn sys_timer_delete(args: &SyscallArgs) -> i64 {
    let id = match timer_id(args.a0) { Ok(id) => id, Err(error) => return error };
    let current = match current() { Ok(current) => current, Err(error) => return error };
    let owner = clock::timer_owner(current);
    let mut guard = backend::lock();
    // SAFETY: STATE serializes all process-wide POSIX timer slot access.
    let slots = unsafe { &mut *current.thread_group.posix_timers.get() };
    if slots.remove(id).is_none() { return err(Errno::Einval); }
    guard.wall.remove(owner.task().tid, id);
    drop(guard);
    runtime::reprogram_posix_timers();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(id: u64) -> SyscallArgs {
        SyscallArgs { a0: id, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 }
    }

    #[test]
    fn invalid_id_precedes_current_task_and_timer_locking() {
        let invalid = args(u64::MAX);
        assert_eq!(sys_timer_gettime(&invalid), err(Errno::Einval));
        assert_eq!(sys_timer_getoverrun(&invalid), err(Errno::Einval));
        assert_eq!(sys_timer_delete(&invalid), err(Errno::Einval));
    }

    #[test]
    fn timer_id_uses_the_abi_int_width() {
        assert_eq!(timer_id(i32::MAX as u64), Ok(i32::MAX as usize));
        assert_eq!(timer_id(u64::MAX), Err(err(Errno::Einval)));
        assert_eq!(timer_id(1u64 << 32), Ok(0));
    }
}

/// Dispatch one POSIX timer syscall number. # C: O(SLOTS)
pub fn timer_dispatch(nr: u64, args: &SyscallArgs) -> Option<i64> {
    use syscall::nrs::*;
    Some(match nr {
        NR_TIMER_CREATE => sys_timer_create(args),
        NR_TIMER_SETTIME => sys_timer_settime(args),
        NR_TIMER_GETTIME => sys_timer_gettime(args),
        NR_TIMER_GETOVERRUN => sys_timer_getoverrun(args),
        NR_TIMER_DELETE => sys_timer_delete(args),
        _ => return None,
    })
}
