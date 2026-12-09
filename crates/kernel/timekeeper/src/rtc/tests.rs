// RTC owner contracts: calendar conversion, the validity gate hctosys applies,
// and that `rtc0` is the first device registered.

use super::*;

fn tm(year: i32, mon: i32, mday: i32, hour: i32, min: i32, sec: i32) -> RtcTime {
    RtcTime { year: year - tm::TM_YEAR_BASE, mon: mon - 1, mday, hour, min, sec, ..RtcTime::default() }
}

#[test]
fn mktime_matches_known_instants() {
    assert_eq!(tm::mktime(1970, 1, 1, 0, 0, 0), 0);
    assert_eq!(tm::mktime(2000, 3, 1, 0, 0, 0), 951_868_800);
    assert_eq!(tm::mktime(2026, 12, 9, 12, 34, 56), 1_796_819_696);
    assert_eq!(tm::mktime(2024, 2, 29, 23, 59, 59), 1_709_251_199);
    // 24:00:00 is midnight of the next day.
    assert_eq!(tm::mktime(1999, 12, 31, 24, 0, 0), tm::mktime(2000, 1, 1, 0, 0, 0));
    assert_eq!(tm_to_time64(&tm(2026, 3, 13, 0, 0, 0)), 1_773_360_000);
}

#[test]
fn validity_rejects_out_of_range_fields_and_pre_epoch_years() {
    assert!(valid_tm(&tm(2026, 12, 9, 23, 59, 59)));
    assert!(valid_tm(&tm(2024, 2, 29, 0, 0, 0)), "leap day");
    assert!(!valid_tm(&tm(2023, 2, 29, 0, 0, 0)), "no leap day in 2023");
    assert!(!valid_tm(&tm(2100, 2, 29, 0, 0, 0)), "century non-leap");
    assert!(valid_tm(&tm(2000, 2, 29, 0, 0, 0)), "400-year leap");
    assert!(!valid_tm(&tm(1969, 12, 31, 23, 59, 59)), "before 1970");
    assert!(!valid_tm(&tm(2026, 4, 31, 0, 0, 0)));
    assert!(!valid_tm(&tm(2026, 13, 1, 0, 0, 0)));
    assert!(!valid_tm(&tm(2026, 1, 0, 0, 0, 0)));
    assert!(!valid_tm(&tm(2026, 1, 1, 24, 0, 0)));
    assert!(!valid_tm(&tm(2026, 1, 1, 0, 60, 0)));
    assert!(!valid_tm(&tm(2026, 1, 1, 0, 0, 60)));
}

#[test]
fn year_days_counts_from_zero() {
    assert_eq!(year_days(1, 0, 2026), 0);
    assert_eq!(year_days(31, 11, 2026), 364);
    assert_eq!(year_days(31, 11, 2024), 365);
    assert_eq!(year_days(1, 2, 2024), 60);
}

#[test]
fn hctosys_lands_mid_second_and_refuses_failure_or_pre_epoch() {
    assert_eq!(hctosys_ns_from(Some(1_796_819_696)), Some(1_796_819_696_500_000_000));
    assert_eq!(hctosys_ns_from(None), None);
    assert_eq!(hctosys_ns_from(Some(-1)), None);
    assert_eq!(persistent_ns_from(Some(2)), Some(2_000_000_000));
}

fn first() -> Option<i64> { Some(1) }
fn second() -> Option<i64> { Some(2) }

#[test]
fn rtc0_is_the_first_registered_device() {
    let mut r = RtcRegistry::new();
    assert!(r.hctosys_device().is_none());
    assert_eq!(r.register(RtcDevice { name: "rtc-efi", read_time: first }), Some(0));
    assert_eq!(r.register(RtcDevice { name: "rtc-pl031", read_time: second }), Some(1));
    let rtc0 = r.hctosys_device().expect("rtc0");
    assert_eq!(rtc0.name, "rtc-efi");
    assert_eq!((rtc0.read_time)(), Some(1));
    assert_eq!(r.get(1).map(|d| d.name), Some("rtc-pl031"));
    for _ in 2..RTC_MAX { assert!(r.register(RtcDevice { name: "x", read_time: first }).is_some()); }
    assert_eq!(r.register(RtcDevice { name: "x", read_time: first }), None, "full");
}
