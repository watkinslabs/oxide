// NAPI ownership contract: only instances an IRQ scheduled are polled; a
// full-weight poll is requeued behind the rest and the pass stops at its
// budget; completion hands the interrupt back unless an IRQ was missed.

extern crate alloc;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::super::limits::NAPI_POLL_WEIGHT;
use super::super::poll_list::{NapiPass, PollList};
use super::*;

/// Per-instance driver model: what the poll returns, and what it observed.
struct Probe {
    id: usize,
    ret: AtomicUsize,
    polls: AtomicUsize,
    rearmed: AtomicUsize,
    /// Completions that found a missed IRQ and kept ownership.
    kept: AtomicUsize,
    /// Simulate an IRQ arriving while the poll runs (device still masked).
    irq_during_poll: AtomicUsize,
    log: &'static sync::Spinlock<Vec<usize>, sync::Socket>,
}

fn probe_poll(n: &'static Napi, budget: usize) -> usize {
    // SAFETY: ctx is the address of a leaked `Probe` stored by `instance` and never freed.
    let p = unsafe { &*(n.ctx() as *const Probe) };
    p.polls.fetch_add(1, Ordering::Relaxed);
    p.log.lock().push(p.id);
    if p.irq_during_poll.swap(0, Ordering::Relaxed) != 0 { assert!(!napi_schedule_prep(n)); }
    let work = p.ret.load(Ordering::Relaxed).min(budget);
    if work < budget {
        if napi_complete_done(n, work) { p.rearmed.fetch_add(1, Ordering::Relaxed); }
        else { p.kept.fetch_add(1, Ordering::Relaxed); }
    }
    work
}

fn list() -> &'static PollList { Box::leak(Box::new(PollList::new())) }
fn log() -> &'static sync::Spinlock<Vec<usize>, sync::Socket> { Box::leak(Box::new(sync::Spinlock::new(Vec::new()))) }

fn instance(id: usize, ret: usize, log: &'static sync::Spinlock<Vec<usize>, sync::Socket>) -> (&'static Napi, &'static Probe) {
    let probe: &'static Probe = Box::leak(Box::new(Probe {
        id, ret: AtomicUsize::new(ret), polls: AtomicUsize::new(0), rearmed: AtomicUsize::new(0), kept: AtomicUsize::new(0),
        irq_during_poll: AtomicUsize::new(0), log,
    }));
    let n: &'static Napi = Box::leak(Box::new(Napi::new()));
    netif_napi_add(n, probe_poll, probe as *const Probe as usize);
    napi_enable(n);
    (n, probe)
}

/// The hard-IRQ half against a private list: claim, then queue.
fn irq(list: &'static PollList, n: &'static Napi) -> bool {
    if !napi_schedule_prep(n) { return false; }
    list.schedule(n);
    true
}

fn never() -> bool { false }

#[test]
fn unscheduled_instances_are_never_polled() {
    let (list, log) = (list(), log());
    let (a, pa) = instance(1, 0, log);
    let (_b, pb) = instance(2, 0, log);
    let (_c, pc) = instance(3, 0, log);
    // Passes with nothing scheduled — loopback and socket traffic raise NET_RX
    // constantly — must not touch any device.
    for _ in 0..1000 { assert_eq!(list.run(300, never), NapiPass::default()); }
    assert!(irq(list, a));
    let pass = list.run(300, never);
    assert_eq!((pass.work, pass.more, pass.squeezed), (0, false, false));
    assert_eq!(pa.polls.load(Ordering::Relaxed), 1);
    assert_eq!((pb.polls.load(Ordering::Relaxed), pc.polls.load(Ordering::Relaxed)), (0, 0),
        "an instance its IRQ never scheduled was polled");
    // Completed: the next pass polls nothing again.
    for _ in 0..10 { list.run(300, never); }
    assert_eq!(pa.polls.load(Ordering::Relaxed), 1);
    assert!(!a.is_scheduled());
}

#[test]
fn a_second_irq_while_scheduled_does_not_double_queue() {
    let (list, log) = (list(), log());
    let (a, pa) = instance(1, 0, log);
    assert!(irq(list, a));
    assert!(!irq(list, a), "already owned by NET_RX");
    // MISSED was recorded by the second claim: completion requeues once, and
    // the pass picks the refilled list up before it returns.
    assert!(!list.run(300, never).more);
    assert_eq!(pa.polls.load(Ordering::Relaxed), 2);
    assert_eq!(pa.kept.load(Ordering::Relaxed), 1);
    assert_eq!(pa.rearmed.load(Ordering::Relaxed), 1, "only the final completion re-enables");
    assert!(list.is_empty());
}

#[test]
fn full_weight_poll_stays_queued_and_does_not_rearm() {
    let (list, log) = (list(), log());
    let (a, pa) = instance(1, usize::MAX, log); // always more than its weight
    let (b, _) = instance(2, 3, log);
    assert!(irq(list, a));
    assert!(irq(list, b));
    let pass = list.run(300, never);
    assert_eq!(pass.work, NAPI_POLL_WEIGHT + 3);
    assert!(pass.more, "a full-weight instance stays owned and queued");
    assert!(!pass.squeezed);
    assert!(a.is_scheduled());
    assert_eq!(pa.rearmed.load(Ordering::Relaxed), 0, "a full-weight poll must not re-enable");
    // A was requeued at the end of the pass, so an IRQ after the pass queues
    // B behind it.
    assert!(irq(list, b));
    list.run(300, never);
    assert_eq!(&log.lock()[..], &[1, 2, 1, 2]);
}

#[test]
fn a_pass_stops_at_its_budget_and_keeps_the_rest_queued() {
    let (list, log) = (list(), log());
    let insts: Vec<_> = (0..6).map(|i| instance(i, usize::MAX, log)).collect();
    for (n, _) in &insts { assert!(irq(list, n)); }
    let budget = 2 * NAPI_POLL_WEIGHT + 1;
    let pass = list.run(budget, never);
    assert_eq!(pass.work, 3 * NAPI_POLL_WEIGHT, "the poll that crosses the budget still counts");
    assert!(pass.squeezed && pass.more);
    assert_eq!(&log.lock()[..], &[0, 1, 2]);
    // Unreached instances run first next time, then the requeued ones.
    list.run(3 * NAPI_POLL_WEIGHT, never);
    assert_eq!(&log.lock()[3..], &[3, 4, 5]);
    list.run(3 * NAPI_POLL_WEIGHT, never);
    assert_eq!(&log.lock()[6..], &[0, 1, 2]);
}

#[test]
fn a_pass_stops_at_its_time_limit() {
    let (list, log) = (list(), log());
    let (a, _) = instance(1, 0, log);
    let (b, pb) = instance(2, 0, log);
    assert!(irq(list, a));
    assert!(irq(list, b));
    let pass = list.run(300, || true);
    assert!(pass.squeezed && pass.more);
    assert_eq!(pb.polls.load(Ordering::Relaxed), 0);
    list.run(300, never);
    assert_eq!(pb.polls.load(Ordering::Relaxed), 1);
}

#[test]
fn complete_reenables_unless_an_irq_was_missed() {
    let (list, log) = (list(), log());
    let (a, pa) = instance(1, 5, log);
    assert!(irq(list, a));
    pa.irq_during_poll.store(1, Ordering::Relaxed);
    let pass = list.run(300, never);
    // The missed IRQ keeps the interrupt masked and requeues the instance; the
    // same pass finds it refilled and polls it again, which completes cleanly.
    assert_eq!(pa.kept.load(Ordering::Relaxed), 1, "missed IRQ: completion must not re-enable");
    assert_eq!(pa.polls.load(Ordering::Relaxed), 2);
    assert_eq!(pa.rearmed.load(Ordering::Relaxed), 1, "clean completion re-enables");
    assert_eq!((pass.work, pass.more), (10, false));
    assert!(!a.is_scheduled());
    assert!(irq(list, a), "after completion the IRQ owns scheduling again");
}

#[test]
fn disable_blocks_scheduling_and_takes_a_full_weight_instance() {
    let (list, log) = (list(), log());
    let (a, pa) = instance(1, 0, log);
    napi_disable(a);
    assert!(!irq(list, a), "a disabled instance is not schedulable");
    list.run(300, never);
    assert_eq!(pa.polls.load(Ordering::Relaxed), 0);
    netif_napi_del(a);
    // Full weight with a disable pending: completed, not requeued.
    let (b, pb) = instance(2, usize::MAX, log);
    assert!(irq(list, b));
    b.state.fetch_or(NAPI_STATE_DISABLE, Ordering::AcqRel);
    let pass = list.run(300, never);
    assert!(!pass.more);
    assert!(!b.is_scheduled(), "disable takes the instance");
    assert_eq!(pb.polls.load(Ordering::Relaxed), 1);
}

#[test]
fn adding_an_instance_claims_the_net_rx_slot() {
    let (_a, _) = instance(1, 0, log());
    assert!(super::super::action::installed());
    let previous = softirq::set_handler(softirq::Slot::NetRx, super::super::action::net_rx_action);
    assert!(!previous.is_null(), "NET_RX slot was already claimed by the drain");
}
