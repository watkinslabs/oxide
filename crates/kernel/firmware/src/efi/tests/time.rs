// EFI_TIME → rtc_time conversion as `rtc-efi` performs it, then the RTC
// core's validity gate.

use crate::efi::time::{convert_from_efi_time, efi_time_to_secs};
use crate::efi::uapi::*;

fn eft(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> EfiTime {
    EfiTime { year, month, day, hour, minute, second, timezone: EFI_UNSPECIFIED_TIMEZONE, ..EfiTime::default() }
}

#[test]
fn efi_time_layout_is_the_firmware_record() {
    assert_eq!(core::mem::size_of::<EfiTime>(), 16);
    assert_eq!(core::mem::offset_of!(EfiTime, nanosecond), 8);
    assert_eq!(core::mem::offset_of!(EfiTime, timezone), 12);
    assert_eq!(core::mem::offset_of!(EfiTime, daylight), 14);
    assert_eq!(core::mem::size_of::<EfiTimeCap>(), 12);
}

#[test]
fn a_valid_reading_converts_field_for_field() {
    let tm = convert_from_efi_time(&eft(2026, 12, 9, 12, 34, 56)).expect("valid");
    assert_eq!((tm.year, tm.mon, tm.mday, tm.hour, tm.min, tm.sec), (126, 11, 9, 12, 34, 56));
    assert_eq!(tm.yday, 342);
    assert_eq!(tm.wday, 3, "2026-12-09 is a Wednesday");
    assert_eq!(efi_time_to_secs(&eft(2026, 12, 9, 12, 34, 56)), Some(1_796_819_696));
    assert_eq!(convert_from_efi_time(&eft(2024, 2, 29, 0, 0, 0)).map(|t| (t.yday, t.wday)), Some((59, 4)));
}

#[test]
fn every_out_of_range_field_is_refused() {
    for bad in [eft(2026, 1, 1, 0, 0, 60), eft(2026, 1, 1, 0, 60, 0), eft(2026, 1, 1, 24, 0, 0),
                eft(2026, 1, 0, 0, 0, 0), eft(2026, 1, 32, 0, 0, 0), eft(2026, 0, 1, 0, 0, 0),
                eft(2026, 13, 1, 0, 0, 0), eft(1899, 1, 1, 0, 0, 0), eft(10000, 1, 1, 0, 0, 0)] {
        assert_eq!(convert_from_efi_time(&bad), None, "{bad:?}");
        assert_eq!(efi_time_to_secs(&bad), None, "{bad:?}");
    }
    // In range for EFI_TIME, refused by the RTC core: before 1970, Feb 30.
    assert!(convert_from_efi_time(&eft(1969, 12, 31, 0, 0, 0)).is_some());
    assert_eq!(efi_time_to_secs(&eft(1969, 12, 31, 0, 0, 0)), None);
    assert_eq!(efi_time_to_secs(&eft(2026, 2, 30, 0, 0, 0)), None);
}

#[test]
fn timezone_is_ignored_the_clock_is_read_as_utc() {
    let utc = efi_time_to_secs(&eft(2026, 12, 9, 12, 0, 0));
    for tz in [0i16, -480, 60, 1440, EFI_UNSPECIFIED_TIMEZONE] {
        assert_eq!(efi_time_to_secs(&EfiTime { timezone: tz, ..eft(2026, 12, 9, 12, 0, 0) }), utc, "tz {tz}");
    }
}

#[test]
fn daylight_sets_isdst_only() {
    let isdst = |daylight| convert_from_efi_time(&EfiTime { daylight, ..eft(2026, 7, 1, 12, 0, 0) }).map(|t| t.isdst);
    assert_eq!(isdst(EFI_TIME_ADJUST_DAYLIGHT | EFI_TIME_IN_DAYLIGHT), Some(1));
    assert_eq!(isdst(EFI_TIME_ADJUST_DAYLIGHT), Some(0));
    assert_eq!(isdst(EFI_TIME_IN_DAYLIGHT), Some(-1));
    assert_eq!(isdst(0), Some(-1));
    let base = efi_time_to_secs(&eft(2026, 7, 1, 12, 0, 0));
    assert_eq!(efi_time_to_secs(&EfiTime { daylight: EFI_TIME_ADJUST_DAYLIGHT | EFI_TIME_IN_DAYLIGHT, ..eft(2026, 7, 1, 12, 0, 0) }), base);
}
