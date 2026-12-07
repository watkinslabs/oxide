//! Wait-slot arithmetic and result encoding.
use super::*;

#[test]
fn the_queue_takes_the_slot_after_the_named_objects() {
    assert_eq!(queue_result(0), WAIT_OBJECT_0);
    assert_eq!(queue_result(3), WAIT_OBJECT_0 + 3);
    assert_eq!(object_result(2), WAIT_OBJECT_0 + 2);
}

#[test]
fn a_count_that_leaves_no_slot_for_the_queue_is_refused() {
    assert!(count_admitted(0));
    assert!(count_admitted(MAXIMUM_WAIT_OBJECTS - 1));
    assert!(!count_admitted(MAXIMUM_WAIT_OBJECTS));
    assert!(!count_admitted(u32::MAX));
}

#[test]
fn an_infinite_timeout_has_no_deadline_and_a_finite_one_converts_to_nanoseconds() {
    assert_eq!(deadline_ns(1_000, INFINITE), None);
    assert_eq!(deadline_ns(1_000, 0), Some(1_000));
    assert_eq!(deadline_ns(1_000, 5), Some(5_001_000));
    assert_eq!(deadline_ns(u64::MAX, 5), Some(u64::MAX));
}

#[test]
fn only_an_input_available_wait_is_satisfied_by_queued_input() {
    assert_eq!(wake_mask(0, 0xff), 0);
    assert_eq!(wake_mask(MWMO_ALERTABLE, 0xff), 0);
    assert_eq!(wake_mask(MWMO_INPUTAVAILABLE, 0xff), 0xff);
    assert_eq!(wake_mask(MWMO_INPUTAVAILABLE | MWMO_ALERTABLE, 0x08), 0x08);
}

#[test]
fn wait_message_reports_success_for_every_outcome_but_failure() {
    assert_eq!(wait_message_result(WAIT_OBJECT_0), 1);
    assert_eq!(wait_message_result(WAIT_TIMEOUT), 1);
    assert_eq!(wait_message_result(WAIT_IO_COMPLETION), 1);
    assert_eq!(wait_message_result(WAIT_FAILED), 0);
}

fn satisfied(index: usize, abandoned: bool) -> sched::nt_object::SelectOutcome {
    sched::nt_object::SelectOutcome::Satisfied(sched::nt_object::Satisfied { index, abandoned })
}

/// An object answers with its index, the queue at the slot after the
/// objects, an abandoned mutant in the abandoned range; an interrupted wait
/// has no answer: it is restarted.
#[test]
fn select_outcomes_map_to_message_wait_results() {
    use sched::nt_object::SelectOutcome;
    assert_eq!(select_result(satisfied(1, false), 2), Some(WAIT_OBJECT_0 + 1));
    assert_eq!(select_result(satisfied(2, false), 2), Some(WAIT_OBJECT_0 + 2), "the queue slot");
    assert_eq!(select_result(satisfied(0, false), 0), Some(WAIT_OBJECT_0), "a wait naming no object answers at the queue slot");
    assert_eq!(select_result(satisfied(1, true), 2), Some(WAIT_ABANDONED_0 + 1));
    assert_eq!(select_result(SelectOutcome::TimedOut, 2), Some(WAIT_TIMEOUT));
    assert_eq!(select_result(SelectOutcome::UserApc, 2), Some(WAIT_IO_COMPLETION));
    assert_eq!(select_result(SelectOutcome::Interrupted, 2), None);
}
