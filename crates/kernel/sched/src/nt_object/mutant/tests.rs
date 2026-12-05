// Abandonment on owner termination: the owned list is global, so every test
// uses its own owner and waiter thread ids.
use super::*;

#[test]
fn a_waiter_acquires_a_mutant_its_owner_died_holding_as_abandoned() {
    let (owner, waiter) = (9_001, 9_002);
    let mutant = NtMutant::new_shared(None);
    assert!(mutant.try_acquire(owner));
    assert!(!mutant.try_acquire(waiter));
    abandon_owned_mutants(owner);
    assert_eq!(mutant.basic_info(waiter), (1, false, true), "a free mutant counts 1");
    // SAFETY: hosted test; the predicate succeeds before any park.
    assert_eq!(unsafe { mutant.wait(waiter, 0, || 0) }, crate::WaitOutcome::Ready);
    assert!(mutant.take_abandoned_grant(waiter));
    assert!(!mutant.take_abandoned_grant(waiter), "an abandoned grant is reported once");
    assert_eq!(mutant.basic_info(waiter), (0, true, false), "owned once counts 0");
    assert_eq!(mutant.release(waiter), Ok(0));
    assert_eq!(mutant.basic_info(waiter), (1, false, false));
}

#[test]
fn every_recursion_level_of_a_dead_owner_is_dropped() {
    let (owner, waiter) = (9_011, 9_012);
    let mutant = NtMutant::new_shared(Some(owner));
    assert!(mutant.try_acquire(owner)); assert!(mutant.try_acquire(owner));
    abandon_owned_mutants(owner);
    assert_eq!(mutant.release(owner), Err(()), "a dead owner keeps no level to release");
    assert!(mutant.try_acquire(waiter));
    assert!(mutant.take_abandoned_grant(waiter));
}

#[test]
fn a_mutant_released_before_its_owner_exits_is_not_abandoned() {
    let (owner, waiter) = (9_021, 9_022);
    let mutant = NtMutant::new_shared(None);
    assert!(mutant.try_acquire(owner));
    assert_eq!(mutant.release(owner), Ok(0));
    abandon_owned_mutants(owner);
    assert_eq!(mutant.basic_info(waiter), (1, false, false));
    assert!(mutant.try_acquire(waiter));
    assert!(!mutant.take_abandoned_grant(waiter));
}

#[test]
fn another_threads_exit_leaves_ownership_alone() {
    let (owner, bystander, waiter) = (9_031, 9_032, 9_033);
    let mutant = NtMutant::new_shared(Some(owner));
    abandon_owned_mutants(bystander);
    assert!(!mutant.try_acquire(waiter));
    assert_eq!(mutant.basic_info(owner), (0, true, false));
}

#[test]
fn release_by_a_non_owner_is_still_refused() {
    let (owner, other) = (9_041, 9_042);
    let mutant = NtMutant::new_shared(Some(owner));
    assert_eq!(mutant.release(other), Err(()));
    abandon_owned_mutants(owner);
    assert_eq!(mutant.release(other), Err(()), "abandonment does not hand ownership to a releaser");
}
