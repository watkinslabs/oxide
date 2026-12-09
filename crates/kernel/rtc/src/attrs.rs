//! `/sys/class/rtc/rtcN/` attribute contract: which files exist, what each
//! renders, what a write does. The sysfs crate owns the inodes.

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use syscall::Errno;
use timekeeper::rtc::{has, time64_to_tm, tm_to_time64, RtcDevice, RtcTime, RtcWkalrm, FEATURE_ALARM};

use crate::interface as rtc;
use crate::state::{ClassState, Env};
use crate::uapi::MAX_USER_FREQ_LIMIT;

pub const RO_MODE: u16 = 0o444;
pub const RW_MODE: u16 = 0o644;
/// Disabling write: an alarm this far ahead keeps the time valid.
const WAKEALARM_DISABLE_SECS: i64 = 300;

/// Attribute files of one device, in the class attribute order. `wakealarm`
/// needs a wake-capable parent and an alarm, `range` a declared range; no
/// registered driver has a rate offset, so `offset` never shows. # C: O(1)
pub fn list(dev: &RtcDevice) -> Vec<(&'static str, u16)> {
    let mut v = alloc::vec![("name", RO_MODE), ("date", RO_MODE), ("time", RO_MODE), ("since_epoch", RO_MODE),
        ("max_user_freq", RW_MODE), ("hctosys", RO_MODE)];
    if has(dev.features, FEATURE_ALARM) { v.push(("wakealarm", RW_MODE)); }
    if dev.range_max != dev.range_min as u64 { v.push(("range", RO_MODE)); }
    v.push(("dev", RO_MODE));
    v
}

/// `YYYY-MM-DD`. # C: O(1)
pub fn fmt_date(out: &mut String, tm: &RtcTime) { let _ = write!(out, "{:04}-{:02}-{:02}", tm.year + 1900, tm.mon + 1, tm.mday); }
/// `HH:MM:SS`. # C: O(1)
pub fn fmt_time(out: &mut String, tm: &RtcTime) { let _ = write!(out, "{:02}:{:02}:{:02}", tm.hour, tm.min, tm.sec); }

/// Attribute `show` for device `id` with state `st`. # C: O(device read)
pub fn show(st: &ClassState, dev: &RtcDevice, attr: &str, hctosys: bool, devt: Option<(u32, u32)>) -> Result<Vec<u8>, Errno> {
    let mut s = String::new();
    match attr {
        "name" => { let _ = write!(s, "{} {}", dev.driver, dev.parent); }
        "date" => fmt_date(&mut s, &rtc::read_time(dev)?),
        "time" => fmt_time(&mut s, &rtc::read_time(dev)?),
        "since_epoch" => { let _ = write!(s, "{}", tm_to_time64(&rtc::read_time(dev)?)); }
        "max_user_freq" => { let _ = write!(s, "{}", st.max_user_freq); }
        "hctosys" => s.push(if hctosys && st.id == 0 { '1' } else { '0' }),
        "wakealarm" => {
            let a = rtc::read_alarm(st, dev)?;
            if a.enabled == 0 { return Ok(Vec::new()); }
            let _ = write!(s, "{}", tm_to_time64(&a.time));
        }
        "range" => { let _ = write!(s, "[{},{}]", dev.range_min, dev.range_max); }
        "dev" => { let (ma, mi) = devt.ok_or(Errno::Enodev)?; let _ = write!(s, "{ma}:{mi}"); }
        _ => return Err(Errno::Enoent),
    }
    s.push('\n');
    Ok(s.into_bytes())
}

fn parse_err(e: kstrtox::ParseError) -> Errno {
    match e { kstrtox::ParseError::Inval => Errno::Einval, kstrtox::ParseError::Range => Errno::Erange }
}

/// `wakealarm` write: absolute seconds, `+N` relative, `+=N` extend the
/// armed alarm; a past time disarms. # C: O(device I/O)
pub fn store_wakealarm<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E, buf: &[u8]) -> Result<usize, Errno> {
    let now = tm_to_time64(&rtc::read_time(dev)?);
    let (mut rest, mut adjust, mut push) = (buf, false, false);
    if let Some(r) = rest.strip_prefix(b"+") {
        if let Some(r2) = r.strip_prefix(b"=") { rest = r2; push = true; } else { rest = r; adjust = true; }
    }
    let mut alarm = kstrtox::kstrtoll(rest, kstrtox::BASE_AUTO).map_err(parse_err)?;
    if adjust { alarm += now; }
    let enabled = if alarm > now || push {
        let cur = rtc::read_alarm(st, dev)?;
        if cur.enabled != 0 {
            if push { alarm += tm_to_time64(&cur.time); } else { return Err(Errno::Ebusy); }
        } else if push {
            return Err(Errno::Einval);
        }
        1
    } else {
        alarm = now + WAKEALARM_DISABLE_SECS;
        0
    };
    rtc::set_alarm(st, dev, env, &RtcWkalrm { enabled, pending: 0, time: time64_to_tm(alarm) })?;
    Ok(buf.len())
}

/// Attribute `store`. # C: O(device I/O)
pub fn store<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E, attr: &str, buf: &[u8]) -> Result<usize, Errno> {
    match attr {
        "max_user_freq" => {
            let v = kstrtox::kstrtoul(buf, kstrtox::BASE_AUTO).map_err(parse_err)?;
            if v >= MAX_USER_FREQ_LIMIT || v == 0 { return Err(Errno::Einval); }
            st.max_user_freq = v as i32;
            Ok(buf.len())
        }
        "wakealarm" if has(dev.features, FEATURE_ALARM) => store_wakealarm(st, dev, env, buf),
        _ => Err(Errno::Eacces),
    }
}
