//! Broken-down RTC time (`struct rtc_time` fields) and its calendar checks.

/// Days per month, January first, in a common year.
const MONTH_DAYS: [u8; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
/// Days before each month, January first, common and leap year.
const YEAR_DAYS: [[u16; 12]; 2] = [
    [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334],
    [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335],
];
/// `tm_year` counts from this year.
pub const TM_YEAR_BASE: i32 = 1900;
/// Smallest `tm_year` an RTC reading may carry: 1970.
const TM_YEAR_MIN: i32 = 70;
/// Days from 0000-03-01 (Gregorian, shifted) to 1970-01-01, the mktime constant.
const MKTIME_EPOCH_DAYS: i64 = 719_499;

/// RTC broken-down time. `mon` 0-11, `year` since 1900, `isdst` -1 unknown.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RtcTime {
    pub sec: i32, pub min: i32, pub hour: i32, pub mday: i32, pub mon: i32,
    pub year: i32, pub wday: i32, pub yday: i32, pub isdst: i32,
}

/// Gregorian leap year. # C: O(1)
pub const fn is_leap(year: u32) -> bool { (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 }

/// Days in month `mon` (0-11) of `year`. # C: O(1)
pub fn month_days(mon: u32, year: u32) -> u32 {
    u32::from(MONTH_DAYS[mon as usize % 12]) + u32::from(is_leap(year) && mon == 1)
}

/// Day of the year, 0-365, for `day` (1-31) of month `mon` (0-11). # C: O(1)
pub fn year_days(day: u32, mon: u32, year: u32) -> u32 {
    u32::from(YEAR_DAYS[usize::from(is_leap(year))][mon as usize % 12]) + day - 1
}

/// Whether `tm` is a valid RTC reading: 1970 or later, every field in range.
/// # C: O(1)
pub fn valid_tm(tm: &RtcTime) -> bool {
    if tm.year < TM_YEAR_MIN || tm.year > i32::MAX - TM_YEAR_BASE { return false; }
    if !(0..12).contains(&tm.mon) || tm.mday < 1 { return false; }
    if tm.mday as u32 > month_days(tm.mon as u32, (tm.year + TM_YEAR_BASE) as u32) { return false; }
    (0..24).contains(&tm.hour) && (0..60).contains(&tm.min) && (0..60).contains(&tm.sec)
}

/// Unix seconds for a Gregorian date (`mon` 1-12). # C: O(1)
pub fn mktime(year: u32, mon: u32, day: u32, hour: u32, min: u32, sec: u32) -> i64 {
    // March-based year so the leap day is the last day of the year.
    let (year, mon) = if mon <= 2 { (i64::from(year) - 1, i64::from(mon) + 10) } else { (i64::from(year), i64::from(mon) - 2) };
    let days = year / 4 - year / 100 + year / 400 + 367 * mon / 12 + i64::from(day) + year * 365 - MKTIME_EPOCH_DAYS;
    ((days * 24 + i64::from(hour)) * 60 + i64::from(min)) * 60 + i64::from(sec)
}

/// Unix seconds for a valid `tm`. # C: O(1)
pub fn tm_to_time64(tm: &RtcTime) -> i64 {
    mktime((tm.year + TM_YEAR_BASE) as u32, (tm.mon + 1) as u32, tm.mday as u32,
           tm.hour as u32, tm.min as u32, tm.sec as u32)
}
