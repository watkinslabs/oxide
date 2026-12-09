//! CMOS alarm: the hour/minute/second match registers plus the FADT day and
//! month extensions, the alarm-interrupt enable bit and the interrupt
//! status decode.

use super::mc146818::*;
use syscall::Errno;
use timekeeper::rtc::{month_days, tm_to_time64, RtcTime, RtcWkalrm};

/// FADT extension indexes the alarm uses (0 = absent).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct AlarmRegs { pub day: u8, pub mon: u8 }

/// Day-of-month alarm readback mask (upper bits are reserved).
const DAY_ALARM_MASK: u8 = 0x3f;
/// "Don't care" alarm register value.
const ALARM_ANY: u8 = 0xff;
const SECS_PER_DAY: i64 = 86_400;

/// Raw alarm registers → alarm. Fields the chip did not match on are -1.
/// # C: O(1)
pub fn decode_alarm(sec: u8, min: u8, hour: u8, mday: u8, mon: u8, ctrl: u8, regs: AlarmRegs) -> RtcWkalrm {
    let mut a = RtcWkalrm::unknown();
    let (mut s, mut m, mut h) = (i32::from(sec), i32::from(min), i32::from(hour));
    let mut d = if regs.day != 0 { let v = i32::from(mday & DAY_ALARM_MASK); if v == 0 { -1 } else { v } } else { -1 };
    let mut mo = if regs.day != 0 && regs.mon != 0 { if mon == 0 { -1 } else { i32::from(mon) } } else { -1 };
    if ctrl & RTC_DM_BINARY == 0 {
        let b = |v: i32, lim: u32| if (v as u32) < lim { i32::from(bcd2bin(v as u8)) } else { -1 };
        s = b(s, 0x60); m = b(m, 0x60); h = b(h, 0x24);
        if regs.day != 0 {
            d = if (d as u32) <= 0x31 { i32::from(bcd2bin(d as u8)) } else { -1 };
            if regs.mon != 0 { mo = if (mo as u32) <= 0x12 { i32::from(bcd2bin(mo as u8)) - 1 } else { -1 }; }
        }
    }
    a.time.sec = s; a.time.min = m; a.time.hour = h; a.time.mday = d; a.time.mon = mo;
    a.enabled = u8::from(ctrl & RTC_AIE != 0);
    a.pending = 0;
    a
}

/// `cmos_validate_alarm`: how far ahead the chip's match registers reach.
/// # C: O(1)
pub fn validate_alarm(now: &RtcTime, alarm: &RtcTime, regs: AlarmRegs) -> Result<(), Errno> {
    let t_alrm = tm_to_time64(alarm);
    let t_max = if regs.day == 0 {
        tm_to_time64(now) + SECS_PER_DAY - 1
    } else {
        let mut max = *now;
        if regs.mon == 0 {
            if max.mon == 11 { max.mon = 0; max.year += 1; } else { max.mon += 1; }
        } else {
            max.year += 1;
        }
        // The month-length lookup takes `tm_year` as given.
        let mdays = month_days(max.mon as u32, max.year as u32) as i32;
        if max.mday > mdays { max.mday = mdays; }
        tm_to_time64(&max) - 1
    };
    if t_alrm > t_max { Err(Errno::Einval) } else { Ok(()) }
}

/// Alarm register values in chip encoding (BCD encodes "any" as 0xff).
/// # C: O(1)
pub fn encode_alarm(t: &RtcTime, binary: bool) -> [u8; 5] {
    let (mon, mday, hrs, min, sec) = (t.mon + 1, t.mday, t.hour, t.min, t.sec);
    if binary { return [mon as u8, mday as u8, hrs as u8, min as u8, sec as u8]; }
    let e = |v: i32, ok: bool| if ok { bin2bcd(v as u8) } else { ALARM_ANY };
    [e(mon, mon <= 12), e(mday, (1..=31).contains(&mday)), e(hrs, hrs < 24), e(min, min < 60), e(sec, sec < 60)]
}

/// Interrupt causes to report from a register-C read: the enabled sources,
/// and only when the chip flags an interrupt. # C: O(1)
pub fn pending_events(intr: u8, ctrl: u8) -> u8 {
    let s = intr & ((ctrl & RTC_IRQMASK) | RTC_IRQF);
    if s & RTC_IRQMASK != 0 { s } else { 0 }
}

/// `cmos_checkintr` after an enable change: report what is pending.
fn check_intr<C: Cmos>(c: &mut C, ctrl: u8) -> u8 { pending_events(c.read(RTC_INTR_FLAGS), ctrl) }

/// Set `mask` in register B, flushing stale status first; returns causes
/// pending afterwards. # C: O(1)
pub fn irq_enable<C: Cmos>(c: &mut C, mask: u8) -> u8 {
    let ctrl = c.read(RTC_CONTROL);
    let mut ev = check_intr(c, ctrl);
    let ctrl = ctrl | mask;
    c.write(RTC_CONTROL, ctrl);
    ev |= check_intr(c, ctrl);
    ev
}

/// Clear `mask` in register B; returns causes still pending. # C: O(1)
pub fn irq_disable<C: Cmos>(c: &mut C, mask: u8) -> u8 {
    let ctrl = c.read(RTC_CONTROL) & !mask;
    c.write(RTC_CONTROL, ctrl);
    check_intr(c, ctrl)
}

/// Read the alarm registers within an update-free window; `EIO` if none
/// opens. # C: O(timeout)
pub fn read_alarm<C: Cmos>(c: &mut C, regs: AlarmRegs) -> Result<RtcWkalrm, Errno> {
    let mut raw = [0u8; 6];
    let ok = avoid_uip(c, ALARM_TIMEOUT_MS, |c, _| {
        raw = [c.read(RTC_SECONDS_ALARM), c.read(RTC_MINUTES_ALARM), c.read(RTC_HOURS_ALARM),
               if regs.day != 0 { c.read(regs.day) } else { 0 },
               if regs.day != 0 && regs.mon != 0 { c.read(regs.mon) } else { 0 },
               c.read(RTC_CONTROL)];
    });
    if !ok { return Err(Errno::Eio); }
    Ok(decode_alarm(raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], regs))
}

/// Program the alarm within an update-free window: mask AIE, write the
/// match registers, re-enable when requested. Returns causes pending after
/// the enable, `ETIMEDOUT` if no window opens. # C: O(timeout)
pub fn write_alarm<C: Cmos>(c: &mut C, v: [u8; 5], enabled: bool, regs: AlarmRegs) -> Result<u8, Errno> {
    let [mon, mday, hrs, min, sec] = v;
    let mut ev = 0;
    let ok = avoid_uip(c, ALARM_TIMEOUT_MS, |c, _| {
        ev = irq_disable(c, RTC_AIE);
        c.write(RTC_HOURS_ALARM, hrs);
        c.write(RTC_MINUTES_ALARM, min);
        c.write(RTC_SECONDS_ALARM, sec);
        if regs.day != 0 {
            c.write(regs.day, mday);
            if regs.mon != 0 { c.write(regs.mon, mon); }
        }
        if enabled { ev |= irq_enable(c, RTC_AIE); }
    });
    if ok { Ok(ev) } else { Err(Errno::Etimedout) }
}

/// Interrupt service: read and clear status, make an alarm one-shot by
/// masking AIE. Returns the causes to report (0 = not ours). # C: O(1)
pub fn service<C: Cmos>(c: &mut C) -> u8 {
    let intr = c.read(RTC_INTR_FLAGS);
    let mut ctrl = c.read(RTC_CONTROL);
    let s = intr & ((ctrl & RTC_IRQMASK) | RTC_IRQF);
    if s & RTC_AIE != 0 {
        ctrl &= !RTC_AIE;
        c.write(RTC_CONTROL, ctrl);
        let _ = c.read(RTC_INTR_FLAGS);
    }
    if s & RTC_IRQMASK != 0 { s } else { 0 }
}
