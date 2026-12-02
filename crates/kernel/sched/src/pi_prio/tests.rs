use super::policy::*;
use crate::{SchedClass, SchedPolicy};

const fn rt(p: u8) -> SchedClass { SchedClass::Rt { prio: p, policy: SchedPolicy::Fifo } }
const fn rr(p: u8) -> SchedClass { SchedClass::Rt { prio: p, policy: SchedPolicy::Rr } }
const fn fair(w: u32) -> SchedClass { SchedClass::Normal { weight: w } }

#[test]
fn an_rt_waiter_boosts_a_fair_owner() {
    assert_eq!(boost_class(fair(1024), &[rt(50)]), Some(rt(50)));
}

#[test]
fn a_fair_waiter_never_demotes_an_rt_owner() {
    assert_eq!(boost_class(rt(50), &[fair(1024)]), None);
}

#[test]
fn the_highest_of_several_waiters_wins() {
    assert_eq!(boost_class(fair(1024), &[rt(10), rt(80), fair(88), rt(30)]), Some(rt(80)));
}

#[test]
fn an_equal_priority_waiter_does_not_boost() {
    assert_eq!(boost_class(rt(50), &[rt(50), rt(20)]), None,
               "an equal-rank waiter needs no boost; a pointless requeue would send the owner to the tail of its own bucket");
}

#[test]
fn an_inherited_rr_priority_is_adopted_as_fifo() {
    assert_eq!(boost_class(fair(1024), &[rr(60)]), Some(rt(60)),
               "a boosted owner must not be preempted by an RR quantum expiry mid-critical-section");
}

#[test]
fn deadline_outranks_every_rt_priority() {
    assert_eq!(boost_class(rt(99), &[SchedClass::Deadline]), Some(SchedClass::Deadline));
    assert_eq!(boost_class(SchedClass::Deadline, &[rt(99)]), None);
}

#[test]
fn fair_nice_is_not_a_pi_waiter_key() {
    assert_eq!(boost_class(fair(15), &[fair(88761)]), None);
    assert_eq!(boost_class(fair(88761), &[fair(15)]), None);
}

#[test]
fn no_waiters_means_no_boost() {
    assert_eq!(boost_class(fair(1024), &[]), None);
    assert_eq!(boost_class(rt(9), &[]), None);
}

#[test]
fn every_non_rt_non_dl_waiter_has_one_default_key() {
    let fair_key = PiDonorKey { class: fair(1), ..PiDonorKey::default() };
    let idle_key = PiDonorKey::default();
    assert!(!donor_key_outranks(fair_key, idle_key));
    assert!(!donor_key_outranks(idle_key, fair_key));
    assert_eq!(boost_class(SchedClass::Idle, &[fair(1)]), None);
    assert!(outranks(fair(1), SchedClass::Idle));
}

#[test]
fn fair_waiters_never_donate_whatever_their_weight() {
    let heavy = PiDonorKey { class: fair(88_761), ..PiDonorKey::default() };
    let light = PiDonorKey { class: fair(15), ..PiDonorKey::default() };
    assert!(!donor_key_outranks(heavy, light));
    assert!(!donor_key_outranks(light, heavy));
    assert_eq!(boost_class(fair(15), &[fair(88_761)]), None);
    assert_eq!(boost_class(fair(88_761), &[rt(1)]), Some(rt(1)));
}
