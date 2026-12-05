//! Query admission order and timer remaining-time arithmetic.

use super::*;

#[test]
fn the_class_is_judged_before_the_length() {
    assert_eq!(admit(1, 0, PAIR_INFORMATION_BYTES, true), Some(STATUS_INVALID_INFO_CLASS));
    assert_eq!(admit(BASIC_INFORMATION, 12, PAIR_INFORMATION_BYTES, true), Some(STATUS_INFO_LENGTH_MISMATCH), "event and semaphore records are exact");
    assert_eq!(admit(BASIC_INFORMATION, 8, PAIR_INFORMATION_BYTES, true), None);
    assert_eq!(admit(BASIC_INFORMATION, 15, TIMER_INFORMATION_BYTES, false), Some(STATUS_INFO_LENGTH_MISMATCH));
    assert_eq!(admit(BASIC_INFORMATION, 24, TIMER_INFORMATION_BYTES, false), None, "a timer record is a minimum");
}

#[test]
fn a_timer_reports_time_left_to_its_when() {
    assert_eq!(remaining(-1_000, 0, 400), 600, "negative when is a monotonic expiry");
    assert_eq!(remaining(-1_000, 0, 1_400), 0, "passed expiries report zero");
    assert_eq!(remaining(5_000, 4_000, 99_999), 1_000, "positive when is a system time");
    assert_eq!(remaining(0, 7, 7), 0, "an unset timer reports zero");
}
