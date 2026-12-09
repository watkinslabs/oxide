//! Class interface: time, alarm, the device timer queue that multiplexes the
//! alarm and alarm-driven update events onto one hardware alarm, and the
//! periodic-event rate. Every function runs with the class lock held.

use crate::state::{ClassState, Env, Which};
use crate::uapi::{RTC_AF, RTC_MAX_FREQ, RTC_UF};
use syscall::Errno;
use timekeeper::rtc::{has, ktime_to_tm, read_device_time, tm_to_ktime, tm_to_time64, valid_tm, RtcDevice,
                      RtcTime, RtcWkalrm, FEATURE_ALARM, FEATURE_ALARM_RES_MINUTE, FEATURE_UPDATE_INTERRUPT};

const NS_PER_SEC: i64 = 1_000_000_000;
/// Reprogramming attempts before a timer that cannot be armed is dropped.
const SET_ALARM_RETRIES: u32 = 3;

fn alarm_ok(dev: &RtcDevice) -> bool { has(dev.features, FEATURE_ALARM) }

/// `__rtc_read_time`. # C: O(device read)
pub fn read_time(dev: &RtcDevice) -> Result<RtcTime, Errno> { read_device_time(dev) }

/// `rtc_valid_range`: `ERANGE` outside a declared hardware range. # C: O(1)
pub fn valid_range(dev: &RtcDevice, tm: &RtcTime) -> Result<(), Errno> {
    if dev.range_min == dev.range_max as i64 { return Ok(()); }
    let t = tm_to_time64(tm);
    if t < dev.range_min || (t as u64) > dev.range_max || t < 0 { return Err(Errno::Erange); }
    Ok(())
}

/// `rtc_set_time`: validate, pause update events across the write.
/// # C: O(device write)
pub fn set_time<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E, tm: &RtcTime) -> Result<(), Errno> {
    if !valid_tm(tm) { return Err(Errno::Einval); }
    valid_range(dev, tm)?;
    let uie = st.uie_rt.enabled || st.uie_irq_active;
    if uie { update_irq_enable(st, dev, env, false)?; }
    let r = match dev.ops.set_time { Some(f) => f(tm), None => Err(Errno::Einval) };
    env.schedule_irqwork(st.id);
    if uie { update_irq_enable(st, dev, env, true)?; }
    r
}

/// `rtc_read_alarm_internal`: the driver's alarm registers. # C: O(device read)
pub fn read_alarm_internal(dev: &RtcDevice) -> Result<RtcWkalrm, Errno> {
    let f = dev.ops.read_alarm.filter(|_| alarm_ok(dev)).ok_or(Errno::Einval)?;
    let mut a = RtcWkalrm::unknown();
    f(&mut a)?;
    Ok(a)
}

/// `rtc_read_alarm`: the queued alarm timer as the class sees it.
/// # C: O(1)
pub fn read_alarm(st: &ClassState, dev: &RtcDevice) -> Result<RtcWkalrm, Errno> {
    if !alarm_ok(dev) { return Err(Errno::Einval); }
    Ok(RtcWkalrm { enabled: u8::from(st.aie.enabled), pending: 0, time: ktime_to_tm(st.aie.expires) })
}

/// `__rtc_set_alarm`: program the hardware; `ETIME` for a time already past.
/// # C: O(device I/O)
pub fn hw_set_alarm(dev: &RtcDevice, alarm: &RtcWkalrm) -> Result<(), Errno> {
    if !valid_tm(&alarm.time) { return Err(Errno::Einval); }
    let scheduled = tm_to_time64(&alarm.time);
    let now = tm_to_time64(&read_time(dev)?);
    if scheduled <= now { return Err(Errno::Etime); }
    let set = dev.ops.set_alarm.filter(|_| alarm_ok(dev)).ok_or(Errno::Einval)?;
    set(alarm)?;
    if scheduled - now <= 1 {
        let now = tm_to_time64(&read_time(dev)?);
        if scheduled <= now { return Err(Errno::Etime); }
    }
    Ok(())
}

fn arm_hw<E: Env>(st: &ClassState, dev: &RtcDevice, env: &E, expires: i64) -> Result<(), Errno> {
    match hw_set_alarm(dev, &RtcWkalrm { enabled: 1, pending: 0, time: ktime_to_tm(expires) }) {
        Err(Errno::Etime) => { env.schedule_irqwork(st.id); Ok(()) }
        r => r,
    }
}

/// `rtc_timer_enqueue`. # C: O(device I/O)
pub fn timer_enqueue<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E, w: Which) -> Result<(), Errno> {
    let now = tm_to_ktime(&read_time(dev)?);
    let other = match w { Which::Aie => st.uie_rt, Which::Uie => st.aie };
    let next = (other.enabled && other.expires >= now).then_some(other.expires);
    st.timer(w).enabled = true;
    let expires = st.timer(w).expires;
    if next.map_or(true, |n| expires < n) {
        if let Err(e) = arm_hw(st, dev, env, expires) { st.timer(w).enabled = false; return Err(e); }
    }
    Ok(())
}

fn alarm_disable(dev: &RtcDevice) {
    if !alarm_ok(dev) { return; }
    if let Some(f) = dev.ops.alarm_irq_enable { let _ = f(false); }
}

/// `rtc_timer_remove`. # C: O(device I/O)
pub fn timer_remove<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E, w: Which) {
    let head = st.next();
    st.timer(w).enabled = false;
    if head != Some(w) { return; }
    match st.next() {
        None => alarm_disable(dev),
        Some(n) => { let exp = st.timer(n).expires; let _ = arm_hw(st, dev, env, exp); }
    }
}

/// `rtc_timer_do_work`: expire due timers, re-queue periodic ones, program
/// the next alarm. # C: O(device I/O)
pub fn do_work<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E) {
    'again: loop {
        let Ok(tm) = read_time(dev) else { return; };
        let now = tm_to_ktime(&tm);
        while let Some(w) = st.next() {
            if st.timer(w).expires > now { break; }
            st.timer(w).enabled = false;
            st.post(1, match w { Which::Aie => RTC_AF, Which::Uie => RTC_UF });
            env.wake(st.id);
            let t = st.timer(w);
            if t.period != 0 { t.expires += t.period; t.enabled = true; }
        }
        let Some(w) = st.next() else { alarm_disable(dev); return; };
        let alarm = RtcWkalrm { enabled: 1, pending: 0, time: ktime_to_tm(st.timer(w).expires) };
        let mut retry = SET_ALARM_RETRIES;
        loop {
            match hw_set_alarm(dev, &alarm) {
                Ok(()) => return,
                Err(Errno::Etime) => continue 'again,
                Err(_) if retry > 0 => retry -= 1,
                Err(_) => { st.timer(w).enabled = false; continue 'again; }
            }
        }
    }
}

/// `rtc_set_alarm`. # C: O(device I/O)
pub fn set_alarm<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E, alarm: &RtcWkalrm) -> Result<(), Errno> {
    if !alarm_ok(dev) { return Err(Errno::Einval); }
    if !valid_tm(&alarm.time) { return Err(Errno::Einval); }
    valid_range(dev, &alarm.time)?;
    if st.aie.enabled { timer_remove(st, dev, env, Which::Aie); }
    let mut expires = tm_to_ktime(&alarm.time);
    if has(dev.features, FEATURE_ALARM_RES_MINUTE) { expires -= i64::from(alarm.time.sec) * NS_PER_SEC; }
    st.aie.expires = expires;
    st.aie.period = 0;
    if alarm.enabled != 0 { timer_enqueue(st, dev, env, Which::Aie)?; }
    Ok(())
}

/// `rtc_initialize_alarm`: adopt an alarm already set in hardware at
/// registration. # C: O(device read)
pub fn initialize_alarm(st: &mut ClassState, dev: &RtcDevice, alarm: &RtcWkalrm) -> Result<(), Errno> {
    if !valid_tm(&alarm.time) { return Err(Errno::Einval); }
    let now = read_time(dev)?;
    st.aie.expires = tm_to_ktime(&alarm.time);
    st.aie.period = 0;
    if alarm.enabled != 0 && tm_to_ktime(&now) < st.aie.expires { st.aie.enabled = true; }
    Ok(())
}

/// `rtc_alarm_irq_enable`. # C: O(device I/O)
pub fn alarm_irq_enable<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E, enabled: bool) -> Result<(), Errno> {
    if st.aie.enabled != enabled {
        if enabled { timer_enqueue(st, dev, env, Which::Aie)?; } else { timer_remove(st, dev, env, Which::Aie); }
    }
    let f = dev.ops.alarm_irq_enable.filter(|_| alarm_ok(dev)).ok_or(Errno::Einval)?;
    f(enabled)
}

/// `rtc_update_irq_enable`: alarm-driven 1 Hz events when the device can,
/// polled emulation otherwise. # C: O(device I/O)
pub fn update_irq_enable<E: Env>(st: &mut ClassState, dev: &RtcDevice, env: &E, enabled: bool) -> Result<(), Errno> {
    if !enabled && st.uie_irq_active { crate::uie::clear(st, env); return Ok(()); }
    if st.uie_rt.enabled == enabled { return Ok(()); }
    if !has(dev.features, FEATURE_UPDATE_INTERRUPT) || !alarm_ok(dev) {
        return if enabled { crate::uie::set(st, dev, env) } else { crate::uie::clear(st, env); Ok(()) };
    }
    if !enabled { timer_remove(st, dev, env, Which::Uie); return Ok(()); }
    let now = tm_to_ktime(&read_time(dev)?);
    st.uie_rt.expires = now + NS_PER_SEC;
    st.uie_rt.period = NS_PER_SEC;
    timer_enqueue(st, dev, env, Which::Uie)?;
    match dev.ops.alarm_irq_enable { Some(f) => f(true), None => Ok(()) }
}

/// Periodic emulation period at `freq`. # C: O(1)
pub fn pie_period_ns(freq: i32) -> u64 { (NS_PER_SEC as u64) / (freq.max(1) as u64) }

/// `rtc_update_hrtimer`: re-arm (or stop) the periodic emulation. # C: O(1)
fn pie_rearm<E: Env>(st: &mut ClassState, env: &E, enabled: bool) {
    env.cancel_pie(st.id);
    st.pie_gen = st.pie_gen.wrapping_add(1);
    if enabled {
        st.pie_expires = env.monotonic_ns() + pie_period_ns(st.irq_freq);
        env.arm_pie(st.id, st.pie_gen, st.pie_expires);
    }
}

/// `rtc_irq_set_state`. # C: O(1)
pub fn irq_set_state<E: Env>(st: &mut ClassState, env: &E, enabled: bool) {
    pie_rearm(st, env, enabled);
    st.pie_enabled = enabled;
}

/// `rtc_irq_set_freq`: 1..=8192 Hz. # C: O(1)
pub fn irq_set_freq<E: Env>(st: &mut ClassState, env: &E, freq: i32) -> Result<(), Errno> {
    if freq <= 0 || freq > RTC_MAX_FREQ { return Err(Errno::Einval); }
    st.irq_freq = freq;
    if st.pie_enabled { pie_rearm(st, env, true); }
    Ok(())
}

/// Periodic expiry at `now_ns` for generation `gen`: post the overrun count
/// and return the next deadline (`hrtimer_forward_now`); `None` when the
/// emulation was stopped or re-armed since. # C: O(1)
pub fn pie_fire<E: Env>(st: &mut ClassState, env: &E, gen: u32, now_ns: u64) -> Option<u64> {
    if !st.pie_enabled || gen != st.pie_gen { return None; }
    let period = pie_period_ns(st.irq_freq);
    let count = if now_ns >= st.pie_expires { (now_ns - st.pie_expires) / period + 1 } else { 0 };
    st.pie_expires += count * period;
    if count != 0 { st.post(count, crate::uapi::RTC_PF); env.wake(st.id); }
    Some(st.pie_expires)
}
