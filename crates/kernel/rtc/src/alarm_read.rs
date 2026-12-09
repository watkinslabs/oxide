//! `__rtc_read_alarm`: the hardware alarm at registration, with fields the
//! chip does not match on filled from a consistent clock reading and rolled
//! forward past now.

use crate::interface::{read_alarm_internal, read_time};
use syscall::Errno;
use timekeeper::rtc::{month_days, time64_to_tm, tm::is_leap, tm::TM_YEAR_BASE, tm_to_time64, valid_tm, RtcDevice, RtcWkalrm};

const SECS_PER_DAY: i64 = 86_400;
const MONTHS: i32 = 12;
/// Days-of-month window a valid alarm field lies in.
const MDAY_MAX: i32 = 31;

#[derive(Copy, Clone, PartialEq, Eq)]
enum Missing { None, Day, Month, Year }

/// # C: O(device reads)
pub fn hw_read_alarm(dev: &RtcDevice) -> Result<RtcWkalrm, Errno> {
    let mut before = read_time(dev)?;
    let (mut alarm, now) = loop {
        let alarm = read_alarm_internal(dev)?;
        if valid_tm(&alarm.time) { return Ok(alarm); }
        let now = read_time(dev)?;
        if before.min == now.min && before.hour == now.hour && before.mon == now.mon && before.year == now.year {
            break (alarm, now);
        }
        before = now;
    };
    let t = &mut alarm.time;
    if t.sec == -1 { t.sec = now.sec; }
    if t.min == -1 { t.min = now.min; }
    if t.hour == -1 { t.hour = now.hour; }
    let mut missing = Missing::None;
    if t.mday < 1 || t.mday > MDAY_MAX { t.mday = now.mday; missing = Missing::Day; }
    if (t.mon as u32) >= MONTHS as u32 { t.mon = now.mon; if missing == Missing::None { missing = Missing::Month; } }
    if t.year == -1 { t.year = now.year; if missing == Missing::None { missing = Missing::Year; } }
    if !valid_tm(t) { return Err(Errno::Einval); }
    if tm_to_time64(&now) < tm_to_time64(t) { return Ok(alarm); }
    match missing {
        Missing::Day => *t = time64_to_tm(tm_to_time64(t) + SECS_PER_DAY),
        Missing::Month => loop {
            if t.mon < MONTHS - 1 { t.mon += 1; } else { t.mon = 0; t.year += 1; }
            // The month-length lookup takes `tm_year` as given.
            if month_days(t.mon as u32, t.year as u32) as i32 >= t.mday { break; }
        },
        Missing::Year => loop {
            t.year += 1;
            if is_leap((t.year + TM_YEAR_BASE) as u32) || valid_tm(t) { break; }
        },
        Missing::None => {}
    }
    if valid_tm(&alarm.time) { Ok(alarm) } else { Err(Errno::Einval) }
}
