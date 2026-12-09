//! `/dev/rtcN` file operations: exclusive open, the event word `read(2)`
//! returns, release, and the ioctl set with its permission ladder.

use crate::interface as rtc;
use crate::state::{ClassState, Env};
use crate::uapi::*;
use syscall::Errno;
use timekeeper::rtc::{time64_to_tm, tm_to_time64, valid_tm, RtcDevice, RtcWkalrm};

const SECS_PER_DAY: i64 = 86_400;

/// The VFS error a file or attribute operation returns for a class errno.
/// # C: O(1)
pub fn to_vfs(e: Errno) -> vfs::VfsError { vfs::VfsError::from_posix_errno(e.as_i32()) }

/// User-memory access for one ioctl.
pub trait UserIo {
    fn copy_in(&mut self, addr: usize, buf: &mut [u8]) -> Result<(), Errno>;
    fn copy_out(&mut self, addr: usize, buf: &[u8]) -> Result<(), Errno>;
}

/// Capabilities the ioctl ladder consults.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Caps { pub sys_time: bool, pub sys_resource: bool }

/// `rtc_dev_open`: one opener at a time; stale events are discarded.
/// # C: O(1)
pub fn open(st: &mut ClassState) -> Result<(), Errno> {
    if st.busy { return Err(Errno::Ebusy); }
    st.busy = true;
    st.irq_data = 0;
    Ok(())
}

/// `rtc_dev_release`: stop the repeating events this opener enabled; the
/// one-shot alarm stays armed. # C: O(device I/O)
pub fn release<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E) {
    let _ = rtc::update_irq_enable(st, dev, env, false);
    let _ = rtc::update_irq_enable(st, dev, env, false);
    rtc::irq_set_state(st, env, false);
    st.busy = false;
}

/// `read(2)` buffer admission: an `unsigned int` or at least an
/// `unsigned long`; returns the bytes one event word occupies. # C: O(1)
pub fn read_len(count: usize) -> Result<usize, Errno> {
    if count != UINT_SIZE && count < ULONG_SIZE { return Err(Errno::Einval); }
    Ok(if count == UINT_SIZE { UINT_SIZE } else { ULONG_SIZE })
}

/// Take the pending event word, if any. # C: O(1)
pub fn take_events(st: &mut ClassState) -> Option<u64> {
    let d = core::mem::take(&mut st.irq_data);
    (d != 0).then_some(d)
}

/// Permission ladder, ahead of any command work. # C: O(1)
pub fn permission(st: &ClassState, cmd: u32, arg: usize, caps: Caps) -> Result<(), Errno> {
    match cmd {
        RTC_EPOCH_SET | RTC_SET_TIME | RTC_PARAM_SET if !caps.sys_time => Err(Errno::Eacces),
        RTC_IRQP_SET if arg as u64 > st.max_user_freq as u64 && !caps.sys_resource => Err(Errno::Eacces),
        RTC_PIE_ON if st.irq_freq > st.max_user_freq && !caps.sys_resource => Err(Errno::Eacces),
        _ => Ok(()),
    }
}

fn copy_in<const N: usize, U: UserIo>(io: &mut U, arg: usize) -> Result<[u8; N], Errno> {
    let mut b = [0u8; N];
    io.copy_in(arg, &mut b).map_err(|_| Errno::Efault)?;
    Ok(b)
}

fn copy_out<U: UserIo>(io: &mut U, arg: usize, b: &[u8]) -> Result<usize, Errno> {
    io.copy_out(arg, b).map_err(|_| Errno::Efault)?;
    Ok(0)
}

/// `RTC_ALM_SET`: a time-of-day alarm within the next 24 hours.
fn alm_set<E: Env, U: UserIo>(st: &mut ClassState, dev: &RtcDevice, env: &E, io: &mut U, arg: usize) -> Result<usize, Errno> {
    let mut alarm = RtcWkalrm { enabled: 0, pending: 0, time: tm_from(&copy_in(io, arg)?) };
    alarm.time.wday = -1; alarm.time.yday = -1; alarm.time.isdst = -1;
    let now_tm = rtc::read_time(dev)?;
    let now = tm_to_time64(&now_tm);
    alarm.time.mday = now_tm.mday; alarm.time.mon = now_tm.mon; alarm.time.year = now_tm.year;
    if !valid_tm(&alarm.time) { return Err(Errno::Einval); }
    if tm_to_time64(&alarm.time) < now {
        let t = time64_to_tm(now + SECS_PER_DAY);
        alarm.time.mday = t.mday; alarm.time.mon = t.mon; alarm.time.year = t.year;
    }
    rtc::set_alarm(st, dev, env, &alarm).map(|_| 0)
}

/// `RTC_PARAM_GET`/`RTC_PARAM_SET`. The value union is patched in place so
/// the caller's padding round-trips.
fn param<U: UserIo>(dev: &RtcDevice, io: &mut U, arg: usize, set: bool) -> Result<usize, Errno> {
    let mut raw: [u8; RTC_PARAM_SIZE] = copy_in(io, arg)?;
    let p = RtcParam::from_bytes(&raw);
    // Features are read-only; correction needs a rate-offset op and no
    // registered driver has one or a private parameter handler.
    if set { return Err(Errno::Einval); }
    let (value, err) = match p.param {
        RTC_PARAM_FEATURES => (dev.features, (p.index != 0).then_some(Errno::Einval)),
        RTC_PARAM_CORRECTION => return Err(Errno::Einval),
        _ => return Err(Errno::Einval),
    };
    if let Some(e) = err { return Err(e); }
    raw[8..16].copy_from_slice(&value.to_ne_bytes());
    copy_out(io, arg, &raw)
}

/// `rtc_dev_ioctl`. `arg` is the user pointer or, for `RTC_IRQP_SET`, the
/// rate. # C: O(device I/O)
pub fn ioctl<E: Env, U: UserIo>(st: &mut ClassState, dev: &RtcDevice, env: &E, io: &mut U,
                                cmd: u32, arg: usize, caps: Caps) -> Result<usize, Errno> {
    permission(st, cmd, arg, caps)?;
    match cmd {
        RTC_ALM_READ => { let a = rtc::read_alarm(st, dev)?; copy_out(io, arg, &tm_bytes(&a.time)) }
        RTC_ALM_SET => alm_set(st, dev, env, io, arg),
        RTC_RD_TIME => { let tm = rtc::read_time(dev)?; copy_out(io, arg, &tm_bytes(&tm)) }
        RTC_SET_TIME => { let tm = tm_from(&copy_in(io, arg)?); rtc::set_time(st, dev, env, &tm).map(|_| 0) }
        RTC_PIE_ON => { rtc::irq_set_state(st, env, true); Ok(0) }
        RTC_PIE_OFF => { rtc::irq_set_state(st, env, false); Ok(0) }
        RTC_AIE_ON => rtc::alarm_irq_enable(st, dev, env, true).map(|_| 0),
        RTC_AIE_OFF => rtc::alarm_irq_enable(st, dev, env, false).map(|_| 0),
        RTC_UIE_ON => rtc::update_irq_enable(st, dev, env, true).map(|_| 0),
        RTC_UIE_OFF => rtc::update_irq_enable(st, dev, env, false).map(|_| 0),
        RTC_IRQP_SET => rtc::irq_set_freq(st, env, arg as i32).map(|_| 0),
        RTC_IRQP_READ => copy_out(io, arg, &(st.irq_freq as i64 as u64).to_ne_bytes()),
        RTC_WKALM_SET => { let a = wkalrm_from(&copy_in(io, arg)?); rtc::set_alarm(st, dev, env, &a).map(|_| 0) }
        RTC_WKALM_RD => { let a = rtc::read_alarm(st, dev)?; copy_out(io, arg, &wkalrm_bytes(&a)) }
        RTC_PARAM_GET => param(dev, io, arg, false),
        RTC_PARAM_SET => param(dev, io, arg, true),
        // No registered driver supplies a private ioctl handler.
        _ => Err(Errno::Enotty),
    }
}
