use super::*;
use sched::nt_object::{NtObject, NtObjectType, Satisfied};

#[test]
fn handle_slots_are_pointer_sized() {
    assert_eq!(slot_address(0x1000, 0), Some(0x1000));
    assert_eq!(slot_address(0x1000, 1), Some(0x1008));
    assert_eq!(slot_address(0x1000, 63), Some(0x1000 + 63 * 8));
    assert_eq!(slot_address(u64::MAX - 7, 1), None);
}

/// A bad count names the first argument; 1..=64 handles are admitted.
#[test]
fn a_bad_count_is_invalid_parameter_one() {
    assert_eq!(count_status(0), Some(STATUS_INVALID_PARAMETER_1));
    assert_eq!(count_status(65), Some(STATUS_INVALID_PARAMETER_1));
    assert_eq!(count_status(1), None);
    assert_eq!(count_status(64), None);
}

/// `WaitAll` is 0; every other wait type is a wait-any, and the alertable
/// `BOOLEAN` is its register's low byte.
#[test]
fn wait_type_and_alertable_decode() {
    assert_eq!(select_op(0), SelectOp::All);
    assert_eq!(select_op(1), SelectOp::Any);
    assert_eq!(select_op(7), SelectOp::Any);
    assert!(alertable(1) && alertable(0xffff_ff01));
    assert!(!alertable(0xffff_ff00), "garbage above the BOOLEAN byte is not alertable");
}

#[test]
fn pseudo_handles_are_the_top_six_values() {
    assert!(is_pseudo_handle(0xffff_ffff_ffff_ffff) && is_pseudo_handle(0xffff_fffa));
    assert!(!is_pseudo_handle(0xffff_fff9) && !is_pseudo_handle(4));
}

#[test]
fn satisfied_slots_and_the_abandoned_range() {
    assert_eq!(satisfied(0, false), 0);
    assert_eq!(satisfied(63, false), 63);
    assert_eq!(satisfied(5, true), 0x85);
}

/// An interrupted select is never reported: the caller restarts it.
#[test]
fn an_interrupted_select_has_no_status() {
    assert_eq!(outcome_status(SelectOutcome::Interrupted), None);
    assert_eq!(outcome_status(SelectOutcome::TimedOut), Some(STATUS_TIMEOUT));
    assert_eq!(outcome_status(SelectOutcome::Alerted), Some(0x101));
    assert_eq!(outcome_status(SelectOutcome::UserApc), Some(STATUS_USER_APC));
    assert_eq!(outcome_status(SelectOutcome::Satisfied(Satisfied { index: 2, abandoned: true })), Some(0x82));
}

/// A restarted wait resumes the recorded deadline only for the same timeout
/// pointer holding the same value.
#[test]
fn a_restart_resumes_only_its_own_deadline() {
    let record = sched::nt_wait_restart::Record { timeout: 0x7000, raw: -10_000, deadline_ns: 555 };
    assert_eq!(resumed_deadline(Some(record), 0x7000, -10_000), Some(555));
    assert_eq!(resumed_deadline(Some(record), 0x7008, -10_000), None);
    assert_eq!(resumed_deadline(Some(record), 0x7000, -20_000), None);
    assert_eq!(resumed_deadline(None, 0x7000, -10_000), None);
}

/// Every object with a sync is waitable, including file-style internal
/// syncs; objects with none are a type mismatch to a wait.
#[test]
fn waitable_objects_carry_a_sync() {
    use sched::nt_object::{condrv::ConDrvObject, waitable, NtEvent};
    assert!(waitable(&NtObject::new_condrv(1, ConDrvObject::Input, Some(NtEvent::new_shared(true, false)))));
    assert!(!waitable(&NtObject::new_condrv(2, ConDrvObject::Connection, None)));
    assert!(!waitable(&NtObject::new(NtObjectType::Device, 3)), "a device without a sync is not a wait target");
    assert!(waitable(&sched::nt_object::driver::NtDeviceManager::create_object()));
    assert!(!waitable(&NtObject::new(NtObjectType::IoRequest, 1)));
    assert!(!waitable(&NtObject::new(NtObjectType::Key, 4)));
}
