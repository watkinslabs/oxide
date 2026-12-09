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

fn read_first() -> Result<RtcTime, syscall::Errno> { Ok(time64_to_tm(1)) }
fn read_second() -> Result<RtcTime, syscall::Errno> { Ok(time64_to_tm(2)) }
fn read_bad() -> Result<RtcTime, syscall::Errno> { Ok(RtcTime::default()) }
fn set_alarm(_: &RtcWkalrm) -> Result<(), syscall::Errno> { Ok(()) }

const fn ops(read_time: fn() -> Result<RtcTime, syscall::Errno>) -> RtcOps {
    RtcOps { read_time, set_time: None, read_alarm: None, set_alarm: None, alarm_irq_enable: None, proc: None }
}

#[test]
fn rtc0_is_the_first_registered_device() {
    let mut r = RtcRegistry::new();
    assert!(r.hctosys_device().is_none());
    assert_eq!(r.register(RtcDevice::new("rtc-efi", "rtc-efi.0", ops(read_first))), Some(0));
    assert_eq!(r.register(RtcDevice::new("rtc-pl031", "9010000.pl031", ops(read_second))), Some(1));
    let rtc0 = r.hctosys_device().expect("rtc0");
    assert_eq!(rtc0.driver, "rtc-efi");
    assert_eq!(read_device_time(&rtc0).map(|t| tm_to_time64(&t)), Ok(1));
    assert_eq!(r.get(1).map(|d| d.driver), Some("rtc-pl031"));
    for _ in 2..RTC_MAX { assert!(r.register(RtcDevice::new("x", "x", ops(read_first))).is_some()); }
    assert_eq!(r.register(RtcDevice::new("x", "x", ops(read_first))), None, "full");
}

#[test]
fn registration_clears_alarm_without_set_alarm() {
    let mut r = RtcRegistry::new();
    let mut with = ops(read_first);
    with.set_alarm = Some(set_alarm);
    r.register(RtcDevice::new("a", "a", ops(read_first)));
    r.register(RtcDevice::new("b", "b", with));
    assert_eq!(r.get(0).map(|d| d.features), Some(1 << FEATURE_UPDATE_INTERRUPT));
    assert_eq!(r.get(1).map(|d| d.features), Some(FEATURES_DEFAULT));
}

#[test]
fn invalid_hardware_reading_is_einval() {
    let dev = RtcDevice::new("bad", "bad", ops(read_bad));
    assert_eq!(read_device_time(&dev), Err(syscall::Errno::Einval));
}

#[test]
fn time64_to_tm_inverts_mktime_across_the_calendar() {
    let mut t = -86_400 * 365 * 3;
    while t < 4_102_444_800 {
        let tm = time64_to_tm(t);
        assert_eq!(tm_to_time64(&tm), t, "{t}");
        if t >= 0 { assert!(valid_tm(&tm), "{t}"); }
        t += 86_399 * 7 + 3_607;
    }
    let tm = time64_to_tm(1_796_819_696);
    assert_eq!((tm.year, tm.mon, tm.mday, tm.hour, tm.min, tm.sec), (126, 11, 9, 12, 34, 56));
    assert_eq!(tm.wday, 3, "2026-12-09 is a Wednesday");
    assert_eq!(tm.isdst, 0);
}

#[test]
fn time64_to_tm_yday_is_one_past_the_day_of_year() {
    assert_eq!(time64_to_tm(0).yday, 1, "1970-01-01");
    assert_eq!(time64_to_tm(tm::mktime(2024, 3, 1, 0, 0, 0)).yday, 61, "leap March 1");
    assert_eq!(time64_to_tm(tm::mktime(2023, 12, 31, 0, 0, 0)).yday, 365);
    assert_eq!(time64_to_tm(0).wday, 4, "1970-01-01 is a Thursday");
}

#[test]
fn ktime_rounds_partial_seconds_up() {
    assert_eq!(tm_to_time64(&ktime_to_tm(5_000_000_000)), 5);
    assert_eq!(tm_to_time64(&ktime_to_tm(5_000_000_001)), 6);
    assert_eq!(tm_to_ktime(&time64_to_tm(7)), 7_000_000_000);
}
