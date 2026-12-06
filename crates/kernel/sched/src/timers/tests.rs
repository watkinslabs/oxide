// End-to-end POSIX timer lifecycle over the real slot table + state machine,
// driven hosted: create -> settime -> gettime -> expiry -> getoverrun -> delete.
// The `k_itimer` behaviour these assert is `common_timer_set` /
// `common_timer_get` / `posix_timer_fn` / `sys_timer_getoverrun`.



use crate::posix_clock::ClockSpec;
use crate::timer_model::{arm_domain, Expiration, Notify, PosixTimer, TimerSetting};

use super::sigevent::{notify_for, SIGALRM};
use super::slots::TimerTable;

const SIGRTMIN: u32 = 34;

fn table() -> TimerTable { TimerTable::default() }

/// `timer_create` with a NULL sigevent.
fn create(slots: &mut TimerTable, clock: ClockSpec) -> usize {
    let id = slots.reserve(None).expect("free slot");
    let notify = notify_for(None, id, |_| None).expect("NULL sigevent always validates");
    slots.insert(id, PosixTimer::allocate(clock, notify));
    id
}

fn create_rt(slots: &mut TimerTable, clock: ClockSpec, signo: u32) -> usize {
    let id = slots.reserve(None).expect("free slot");
    slots.insert(id, PosixTimer::allocate(clock,
        Notify::Signal { signo, value: 0xabc, target_tid: 0 }));
    id
}

/// `timer_settime`: returns the previous setting, then arms.
fn settime(timer: &mut PosixTimer, now: u64, absolute: bool, value_ns: u64, interval_ns: u64)
    -> TimerSetting
{
    let old = timer.setting(now, false);
    let domain = arm_domain(timer.clock, absolute);
    let deadline = if value_ns == 0 { 0 }
        else if absolute { value_ns.max(1) }
        else { now.saturating_add(value_ns).max(1) };
    timer.set(domain, deadline, interval_ns);
    old
}

#[test]
fn full_lifecycle_create_settime_gettime_expire_getoverrun_delete() {
    let mut slots = table();
    let id = create(&mut slots, ClockSpec::Monotonic);
    assert!(slots.get(id).is_some());
    assert_eq!(slots.get_mut(id).unwrap().notify,
        Notify::Signal { signo: SIGALRM, value: id as u64, target_tid: 0 },
        "a NULL sigevent delivers SIGALRM with the timer id as si_value");

    // Disarmed timer reads back all zeroes.
    assert_eq!(slots.get_mut(id).unwrap().setting(1_000, false), TimerSetting::default());

    // Arm one-shot, 500ns out.
    let old = settime(slots.get_mut(id).unwrap(), 1_000, false, 500, 0);
    assert_eq!(old, TimerSetting::default(), "old_value of a never-armed timer is zero");
    assert_eq!(slots.get_mut(id).unwrap().setting(1_100, false),
        TimerSetting { interval_ns: 0, value_ns: 400 }, "gettime counts down");

    // Not due yet, then due.
    assert_eq!(slots.get_mut(id).unwrap().expire(1_499, false), None);
    assert_eq!(slots.get_mut(id).unwrap().expire(1_500, false),
        Some(Expiration { signo: SIGALRM, value: id as u64, target_tid: 0 }));
    // A one-shot with a signal still pending reports a non-zero remainder,
    // exactly like `common_timer_get`'s `it_value.tv_nsec = 1`.
    assert_eq!(slots.get_mut(id).unwrap().setting(1_600, true), TimerSetting { interval_ns: 0, value_ns: 1 });
    // Once delivered it is fully disarmed.
    slots.get_mut(id).unwrap().reconcile_delivery(1_600, false);
    assert_eq!(slots.get_mut(id).unwrap().setting(1_600, false), TimerSetting::default());
    assert_eq!(slots.get_mut(id).unwrap().overrun_last(1_600, false), 0, "a one-shot never overruns");

    // timer_delete frees the id for reuse.
    slots.remove(id);
    assert!(slots.get(id).is_none());
    assert_eq!(slots.reserve(None), Ok(id + 1));
}

#[test]
fn timer_abstime_arms_at_the_absolute_deadline_not_now_plus_value() {
    let mut slots = table();
    let id = create(&mut slots, ClockSpec::Monotonic);
    settime(slots.get_mut(id).unwrap(), 1_000, true, 1_400, 0);
    assert_eq!(slots.get_mut(id).unwrap().armed_deadline(), 1_400, "ABSTIME takes the value verbatim");
    assert_eq!(slots.get_mut(id).unwrap().setting(1_000, false).value_ns, 400);
    assert_eq!(slots.get_mut(id).unwrap().expire(1_399, false), None);
    assert!(slots.get_mut(id).unwrap().expire(1_400, false).is_some());

    // The same value RELATIVE lands 1_400ns after now instead.
    let other = create(&mut slots, ClockSpec::Monotonic);
    settime(slots.get_mut(other).unwrap(), 1_000, false, 1_400, 0);
    assert_eq!(slots.get_mut(other).unwrap().armed_deadline(), 2_400);
}

#[test]
fn an_absolute_deadline_already_in_the_past_fires_at_once() {
    let mut slots = table();
    let id = create(&mut slots, ClockSpec::Monotonic);
    settime(slots.get_mut(id).unwrap(), 5_000, true, 1, 0);
    assert!(slots.get_mut(id).unwrap().expire(5_000, false).is_some(),
        "an expired ABSTIME timer queues its signal immediately");
}

#[test]
fn zero_it_value_disarms_and_drops_the_interval() {
    let mut slots = table();
    let id = create(&mut slots, ClockSpec::Monotonic);
    settime(slots.get_mut(id).unwrap(), 0, false, 100, 25);
    assert_eq!(slots.get_mut(id).unwrap().setting(0, false), TimerSetting { interval_ns: 25, value_ns: 100 });

    // A zero it_value disarms even with a non-zero it_interval.
    let old = settime(slots.get_mut(id).unwrap(), 10, false, 0, 999);
    assert_eq!(old, TimerSetting { interval_ns: 25, value_ns: 90 },
        "old_value reports the setting that was in force");
    assert_eq!(slots.get_mut(id).unwrap().armed_deadline(), 0);
    assert_eq!(slots.get_mut(id).unwrap().setting(10, false), TimerSetting::default(),
        "a disarmed timer reports a zero interval too");
    assert_eq!(slots.get_mut(id).unwrap().expire(1_000_000, false), None, "a disarmed timer never fires");
}

#[test]
fn periodic_overrun_counts_the_intervals_missed_before_delivery() {
    let mut slots = table();
    let id = create_rt(&mut slots, ClockSpec::Monotonic, SIGRTMIN);
    settime(slots.get_mut(id).unwrap(), 0, false, 100, 10);

    // First expiry queues the signal at t=100.
    assert_eq!(slots.get_mut(id).unwrap().expire(100, false),
        Some(Expiration { signo: SIGRTMIN, value: 0xabc, target_tid: 0 }));
    // The signal is still pending through t=100..145: four more periods elapse
    // (110, 120, 130, 140) without queueing another signal.
    for now in [110u64, 125, 140, 145] {
        assert_eq!(slots.get_mut(id).unwrap().expire(now, true), None, "no second signal while one is pending");
    }
    assert_eq!(slots.get_mut(id).unwrap().overrun_last(145, true), 0,
        "the overrun count is only meaningful once the signal is delivered");

    // Delivery at t=145 caches (145 - 100) / 10 == 4 missed intervals.
    slots.get_mut(id).unwrap().reconcile_delivery(145, false);
    assert_eq!(slots.get_mut(id).unwrap().overrun_last(145, false), 4);
    assert_eq!(slots.get_mut(id).unwrap().overrun_last(145, false), 4, "getoverrun is a cached, repeatable read");

    // Rearming resets the cached count, matching `it_overrun` reinitialisation.
    settime(slots.get_mut(id).unwrap(), 145, false, 100, 10);
    assert_eq!(slots.get_mut(id).unwrap().overrun_last(145, false), 0);
}

#[test]
fn overrun_is_zero_when_the_signal_is_taken_before_the_next_period() {
    let mut slots = table();
    let id = create_rt(&mut slots, ClockSpec::Monotonic, SIGRTMIN);
    settime(slots.get_mut(id).unwrap(), 0, false, 100, 50);
    assert!(slots.get_mut(id).unwrap().expire(100, false).is_some());
    slots.get_mut(id).unwrap().reconcile_delivery(120, false);
    assert_eq!(slots.get_mut(id).unwrap().overrun_last(120, false), 0, "delivered inside the first period");
    assert_eq!(slots.get_mut(id).unwrap().armed_deadline(), 150, "the periodic timer rearmed one interval on");
}

#[test]
fn a_periodic_timer_rearms_itself_and_keeps_firing() {
    let mut slots = table();
    let id = create_rt(&mut slots, ClockSpec::Monotonic, SIGRTMIN);
    settime(slots.get_mut(id).unwrap(), 0, false, 10, 10);
    for tick in 1..=5u64 {
        let now = tick * 10;
        assert!(slots.get_mut(id).unwrap().expire(now, false).is_some(), "period {tick} must fire");
        slots.get_mut(id).unwrap().reconcile_delivery(now, false);
    }
    assert_eq!(slots.get_mut(id).unwrap().armed_deadline(), 60);
}

#[test]
fn sigev_none_timers_never_deliver_but_still_track_time() {
    let mut slots = table();
    let id = slots.reserve(None).unwrap();
    slots.insert(id, PosixTimer::allocate(ClockSpec::Boottime, Notify::None));
    settime(slots.get_mut(id).unwrap(), 0, false, 50, 0);
    assert_eq!(slots.get_mut(id).unwrap().expire(60, false), None, "SIGEV_NONE queues no signal");
    assert_eq!(slots.get_mut(id).unwrap().setting(60, false), TimerSetting::default(),
        "an expired one-shot SIGEV_NONE timer reads back zero, not a stale remainder");
}

#[test]
fn timers_are_per_process_and_a_fresh_table_owns_no_timers() {
    let mut parent = table();
    create(&mut parent, ClockSpec::Monotonic);
    create(&mut parent, ClockSpec::Realtime);
    // `copy_signal()` gives the child an empty `posix_timers` list: fork does
    // not inherit timers, and exit/exec clear them.
    let child = table();
    for id in 0..2 {
        assert!(child.get(id).is_none(), "a forked process starts with no timers");
    }
    assert!(parent.get(0).is_some());
    parent.clear();
    assert!(parent.get(0).is_none(), "exit_itimers leaves nothing behind");
}

#[test]
fn relative_realtime_timers_are_immune_to_a_wall_clock_step() {
    let mut slots = table();
    let id = create(&mut slots, ClockSpec::Realtime);
    settime(slots.get_mut(id).unwrap(), 1_000, false, 500, 0);
    assert_eq!(slots.get_mut(id).unwrap().domain, ClockSpec::Monotonic,
        "a relative CLOCK_REALTIME timer is armed on CLOCK_MONOTONIC");
    let abs = create(&mut slots, ClockSpec::Realtime);
    settime(slots.get_mut(abs).unwrap(), 1_000, true, 5_000, 0);
    assert_eq!(slots.get_mut(abs).unwrap().domain, ClockSpec::Realtime,
        "an absolute CLOCK_REALTIME timer stays on the wall clock and is reprojected");
}

// --- the `_timer` siginfo the expiry delivers (`posix_timer_queue_signal` +
//     `posixtimer_rearm`) -------------------------------------------------

/// A task owning a real `ThreadGroup` timer table, which is what
/// `posixtimer_rearm` resolves `si_tid` against.
fn owner_task() -> alloc::sync::Arc<crate::Task> {
    let t = alloc::sync::Arc::new(crate::Task::new_user(4001, "tmr",
        crate::task::SchedClass::Normal { weight: 1024 },
        vmm::AddressSpace::new(0).unwrap()));
    t.pid.attach(&t);
    t
}

/// The process' timer slots, the same `UnsafeCell` the syscalls reach.
fn owner_slots(t: &crate::Task) -> &mut TimerTable {
    // SAFETY: hosted single-threaded test owns this task exclusively; matches the backend lock contract.
    unsafe { &mut *t.thread_group.posix_timers.get() }
}

#[test]
fn a_dequeued_timer_record_reports_the_same_overrun_timer_getoverrun_does() {
    // Linux fills `si_overrun` in `posixtimer_rearm` from `it_overrun_last` —
    // the exact field `timer_getoverrun(2)` returns. Two readers, one
    // accumulator; a record stamped from anywhere else would be a second,
    // disagreeing source of truth.
    let owner = owner_task();
    let id = {
        let slots = owner_slots(&owner);
        let id = create_rt(slots, ClockSpec::Monotonic, SIGRTMIN);
        // Periodic every 10ns, first expiry at 1ns, signal finally taken at
        // 45ns: four intervals were missed while it sat pending.
        settime(slots.get_mut(id).unwrap(), 0, true, 1, 10);
        assert!(slots.get_mut(id).unwrap().expire(1, false).is_some());
        assert_eq!(slots.get_mut(id).unwrap().overrun_last(45, false), 4, "four missed periods");
        id
    };
    let mut rec = super::signal::timer_record(SIGRTMIN, id, 0xabc);
    assert_eq!(super::signal::timer_id(&rec), id, "si_tid names the timer that fired");
    let stamp = owner_slots(&owner).get(id).unwrap().stamp.clone();
    assert!(super::runtime::posixtimer_rearm(&owner, &mut rec, &stamp));
    let stamped = rec.uid as i64;
    let slots = owner_slots(&owner);
    let again = super::runtime::overrun(slots.get_mut(id).unwrap(), id, &owner);
    assert_eq!(stamped, again, "si_overrun and timer_getoverrun read one accumulator");
    assert_eq!(stamped, 4, "the stamp is the settled count, not a fresh clock read");
}

#[test]
fn stale_timer_records_are_discarded_without_losing_another_sender() {
    use crate::live::send::send_timer_signal_irq;
    use crate::sigsend::SigTarget;
    use crate::signum::Signum;
    let sig = Signum::Sigusr1 as u32;
    let owner = owner_task();
    assert!(owner.thread_group.reserve_timers(sig, 3));
    let old = create_rt(owner_slots(&owner), ClockSpec::Monotonic, sig);
    let next = create_rt(owner_slots(&owner), ClockSpec::Monotonic, sig);
    let old_tag = owner_slots(&owner).get(old).unwrap().stamp.clone();
    let next_tag = owner_slots(&owner).get(next).unwrap().stamp.clone();
    let old_rec = super::signal::timer_record(sig, old, 8);
    let next_rec = super::signal::timer_record(sig, next, 9);
    assert!(send_timer_signal_irq(&owner, old_rec, SigTarget::Process, &old_tag));
    assert!(send_timer_signal_irq(&owner, next_rec, SigTarget::Process, &next_tag));
    owner_slots(&owner).remove(old);
    assert_eq!(owner.dequeue_pending(sig).unwrap().unwrap().value, 9);
    assert!(owner.dequeue_pending(sig).is_none());

    assert!(send_timer_signal_irq(&owner, next_rec, SigTarget::Process, &next_tag));
    owner_slots(&owner).get_mut(next).unwrap().set(ClockSpec::Monotonic, 10, 0);
    assert!(owner.dequeue_pending(sig).is_none());
    // An ordinary queued SI_TIMER has no kernel timer provenance.
    assert!(crate::live::send::send_signal_irq(&owner, old_rec, SigTarget::Process));
    assert_eq!(owner.dequeue_pending(sig), Some(Some(old_rec)));
}

#[test]
fn another_expiry_refreshes_only_its_own_pending_record() {
    use crate::{live::send::send_timer_signal_irq, sigsend::SigTarget, signum::Signum};
    let owner = owner_task();
    let sig = Signum::Sigusr1 as u32;
    assert!(crate::sigqueue::reserve_timers(&owner.sigqueue, sig, 2));
    let first = create_rt(owner_slots(&owner), ClockSpec::Monotonic, sig);
    let second = create_rt(owner_slots(&owner), ClockSpec::Monotonic, sig);
    let first_tag = owner_slots(&owner).get(first).unwrap().stamp.clone();
    let second_tag = owner_slots(&owner).get(second).unwrap().stamp.clone();
    let first_rec = super::signal::timer_record(sig, first, 101);
    let second_rec = super::signal::timer_record(sig, second, 202);
    let send = |info, stamp: &crate::sigqueue::TimerStamp|
        assert!(send_timer_signal_irq(&owner, info, SigTarget::Thread, stamp));
    send(first_rec, &first_tag);
    send(second_rec, &second_tag);
    let first_timer = owner_slots(&owner).get_mut(first).unwrap();
    first_timer.set(ClockSpec::Monotonic, 1, 0);
    send(first_rec, &first_timer.stamp);
    let next = || owner.dequeue_matching(Signum::Sigusr1.bit()).unwrap().1.unwrap().value;
    assert_eq!(next(), 101);
    assert_eq!(next(), 202);
    assert!(owner.dequeue_pending(sig).is_none());
}

#[test]
fn stale_timer_cannot_consume_an_earlier_bitmap_only_signal() {
    use crate::{live::send::send_timer_signal_irq, sigsend::SigTarget, signum::Signum};
    let owner = owner_task();
    let sig = Signum::Sigusr1 as u32;
    assert!(owner.thread_group.reserve_timers(sig, 1));
    owner.thread_group.publish_shared(sig);
    let id = create_rt(owner_slots(&owner), ClockSpec::Monotonic, sig);
    let tag = owner_slots(&owner).get(id).unwrap().stamp.clone();
    let rec = super::signal::timer_record(sig, id, 1);
    assert!(send_timer_signal_irq(&owner, rec, SigTarget::Process, &tag));
    owner_slots(&owner).remove(id);
    assert_eq!(owner.dequeue_pending(sig), Some(None));
    assert!(owner.dequeue_pending(sig).is_none());
}
