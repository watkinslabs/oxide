use super::*;

const MONO: u64 = 5_000_000_000;
const REAL: u64 = 1_700_000_000_000_000_000;
/// `REAL` expressed as an absolute NT time.
const REAL_NT: i64 = ((REAL / 100) + NT_EPOCH_100NS) as i64;

#[test]
fn the_largest_absolute_time_never_expires() {
    assert_eq!(wait_deadline_ns(i64::MAX, MONO, REAL), Some(0));
}

#[test]
fn a_far_absolute_time_saturates_instead_of_failing() {
    assert_eq!(wait_deadline_ns(i64::MAX - 1, MONO, REAL), Some(u64::MAX.min(MONO + (u64::MAX - NT_EPOCH_OFFSET_NS - REAL))));
    assert!(wait_deadline_ns(i64::MAX / 50, MONO, REAL).is_some_and(|d| d > MONO));
}

#[test]
fn relative_and_absolute_times_map_onto_the_monotonic_clock() {
    assert_eq!(wait_deadline_ns(0, MONO, REAL), Some(MONO));
    assert_eq!(wait_deadline_ns(-10_000, MONO, REAL), Some(MONO + 1_000_000));
    assert_eq!(wait_deadline_ns(REAL_NT + 10_000, MONO, REAL), Some(MONO + 1_000_000));
    assert_eq!(wait_deadline_ns(REAL_NT - 10_000, MONO, REAL), Some(MONO), "a past absolute time is due now");
    assert_eq!(wait_deadline_ns(1, MONO, REAL), Some(MONO), "a time before the Unix epoch is due now");
    assert_eq!(wait_deadline_ns(i64::MIN + 1, MONO, REAL), Some(MONO.saturating_add((i64::MAX as u64).saturating_mul(100))));
}
