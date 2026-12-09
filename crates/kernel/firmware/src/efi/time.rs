//! EFI_TIME → `rtc_time`, as the `rtc-efi` driver reads the firmware clock.
//!
//! The firmware clock is taken as UTC: `TimeZone` is ignored, and `Daylight`
//! sets only `isdst`, never an adjustment.

use super::uapi::{EfiTime, EFI_TIME_ADJUST_DAYLIGHT, EFI_TIME_IN_DAYLIGHT, EFI_UNSPECIFIED_TIMEZONE};
use timekeeper::rtc::{tm_to_time64, valid_tm, year_days, RtcTime};

/// Both daylight bits: in daylight saving and adjusting for it.
const EFI_ISDST: u8 = EFI_TIME_ADJUST_DAYLIGHT | EFI_TIME_IN_DAYLIGHT;
/// Year range an EFI_TIME may carry.
const EFI_YEAR_MIN: u16 = 1900;
const EFI_YEAR_MAX: u16 = 9999;

/// Day of the week, 0 = Sunday, for `year` and day-of-year `yday`. # C: O(1)
fn wday(year: i32, yday: i32) -> i32 {
    let ndays = year * (365 % 7) + (year - 1) / 4 - (year - 1) / 100 + (year - 1) / 400 + yday;
    ndays % 7
}

/// Field-range checks and conversion; `None` for an out-of-range field.
/// # C: O(1)
pub fn convert_from_efi_time(eft: &EfiTime) -> Option<RtcTime> {
    if eft.second >= 60 || eft.minute >= 60 || eft.hour >= 24 { return None; }
    if eft.day == 0 || eft.day > 31 || eft.month == 0 || eft.month > 12 { return None; }
    if !(EFI_YEAR_MIN..=EFI_YEAR_MAX).contains(&eft.year) { return None; }
    let yday = year_days(u32::from(eft.day), u32::from(eft.month) - 1, u32::from(eft.year)) as i32;
    let isdst = match eft.daylight & EFI_ISDST {
        EFI_ISDST => 1,
        EFI_TIME_ADJUST_DAYLIGHT => 0,
        _ => -1,
    };
    Some(RtcTime {
        sec: i32::from(eft.second), min: i32::from(eft.minute), hour: i32::from(eft.hour),
        mday: i32::from(eft.day), mon: i32::from(eft.month) - 1,
        year: i32::from(eft.year) - timekeeper::rtc::tm::TM_YEAR_BASE,
        yday, wday: wday(i32::from(eft.year), yday), isdst,
    })
}

/// Unix seconds of a firmware reading: converted, then the RTC core's
/// validity gate. # C: O(1)
pub fn efi_time_to_secs(eft: &EfiTime) -> Option<i64> {
    let tm = convert_from_efi_time(eft)?;
    valid_tm(&tm).then(|| tm_to_time64(&tm))
}

/// `rtc_time` → EFI_TIME for SetTime: zero nanoseconds, unspecified time
/// zone, both daylight bits when `isdst` is nonzero. # C: O(1)
pub fn convert_to_efi_time(tm: &RtcTime) -> EfiTime {
    EfiTime {
        year: (tm.year + timekeeper::rtc::tm::TM_YEAR_BASE) as u16, month: (tm.mon + 1) as u8,
        day: tm.mday as u8, hour: tm.hour as u8, minute: tm.min as u8, second: tm.sec as u8,
        nanosecond: 0, daylight: if tm.isdst != 0 { EFI_ISDST } else { 0 },
        timezone: EFI_UNSPECIFIED_TIMEZONE, ..EfiTime::default()
    }
}
