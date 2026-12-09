//! MC146818 register protocol: the update-in-progress guard and the
//! time read/write sequences, generic over the register transport so the
//! hosted tests drive the same code against a modelled chip.

use syscall::Errno;
use timekeeper::rtc::RtcTime;

/// Register indexes.
pub const RTC_SECONDS: u8 = 0;
pub const RTC_SECONDS_ALARM: u8 = 1;
pub const RTC_MINUTES: u8 = 2;
pub const RTC_MINUTES_ALARM: u8 = 3;
pub const RTC_HOURS: u8 = 4;
pub const RTC_HOURS_ALARM: u8 = 5;
pub const RTC_DAY_OF_MONTH: u8 = 7;
pub const RTC_MONTH: u8 = 8;
pub const RTC_YEAR: u8 = 9;
pub const RTC_FREQ_SELECT: u8 = 10;
pub const RTC_CONTROL: u8 = 11;
pub const RTC_INTR_FLAGS: u8 = 12;
pub const RTC_VALID: u8 = 13;
/// Register A bits.
pub const RTC_UIP: u8 = 0x80;
pub const RTC_DIV_RESET2: u8 = 0x20;
pub const RTC_REF_CLCK_32KHZ: u8 = 0x20;
pub const RTC_AMD_BANK_SELECT: u8 = 0x10;
/// Register A rate select for 1024 Hz.
pub const RTC_RATE_1024HZ: u8 = 0x06;
/// Register B bits.
pub const RTC_SET: u8 = 0x80;
pub const RTC_PIE: u8 = 0x40;
pub const RTC_AIE: u8 = 0x20;
pub const RTC_UIE: u8 = 0x10;
pub const RTC_DM_BINARY: u8 = 0x04;
pub const RTC_24H: u8 = 0x02;
pub const RTC_DST_EN: u8 = 0x01;
/// Register C bits.
pub const RTC_IRQF: u8 = 0x80;
pub const RTC_IRQMASK: u8 = RTC_PIE | RTC_AIE | RTC_UIE;
/// Register D: valid RAM and time.
pub const RTC_VRT: u8 = 0x80;
/// Microseconds between UIP rechecks, and rechecks per millisecond.
const UIP_RECHECK_US: u32 = 100;
const UIP_RECHECKS_PER_MS: u32 = 1000 / UIP_RECHECK_US;
/// Time-read timeout in milliseconds.
pub const GET_TIME_TIMEOUT_MS: u32 = 1000;
/// Alarm access timeout in milliseconds.
pub const ALARM_TIMEOUT_MS: u32 = 10;
/// `tm_year` below this is in the 2000s (two-digit year window).
const YEAR_WINDOW: i32 = 69;
/// Two-digit-year century the window assumes absent a century register.
const BASE_CENTURY: i32 = 19;
/// Largest `tm_year` the chip can hold without a century register.
const YEAR_MAX_NO_CENTURY: u32 = 169;

/// CMOS RAM transport, called with the register lock held.
pub trait Cmos {
    fn read(&mut self, idx: u8) -> u8;
    fn write(&mut self, idx: u8, val: u8);
    fn udelay(&mut self, us: u32);
}

/// BCD byte → binary. # C: O(1)
pub const fn bcd2bin(v: u8) -> u8 { (v & 0x0f) + (v >> 4) * 10 }
/// Binary → BCD byte. # C: O(1)
pub const fn bin2bcd(v: u8) -> u8 { ((v / 10) << 4) | (v % 10) }

/// `mc146818_avoid_UIP`: run `f` against a stable second, outside any update
/// cycle; `false` after `timeout_ms`. `f` may run more than once.
/// # C: O(timeout)
pub fn avoid_uip<C: Cmos>(c: &mut C, timeout_ms: u32, mut f: impl FnMut(&mut C, u8)) -> bool {
    let mut i = 0u32;
    while i / UIP_RECHECKS_PER_MS < timeout_ms {
        i += 1;
        let seconds = c.read(RTC_SECONDS);
        if c.read(RTC_FREQ_SELECT) & RTC_UIP != 0 { c.udelay(UIP_RECHECK_US); continue; }
        if seconds != c.read(RTC_SECONDS) { continue; }
        f(c, seconds);
        if c.read(RTC_FREQ_SELECT) & RTC_UIP != 0 { c.udelay(UIP_RECHECK_US); continue; }
        if seconds != c.read(RTC_SECONDS) { continue; }
        return true;
    }
    false
}

/// Raw register snapshot of one time read.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RawTime { pub sec: u8, pub min: u8, pub hour: u8, pub mday: u8, pub mon: u8, pub year: u8, pub century: u8, pub ctrl: u8 }

/// Snapshot → `rtc_time`: BCD unless binary mode, century register (or the
/// 1970–2069 window), zero-based month. `wday`/`yday`/`isdst` stay 0. # C: O(1)
pub fn decode_time(raw: RawTime) -> RtcTime {
    let bcd = raw.ctrl & RTC_DM_BINARY == 0;
    let f = |v: u8| i32::from(if bcd { bcd2bin(v) } else { v });
    let mut tm = RtcTime { sec: f(raw.sec), min: f(raw.min), hour: f(raw.hour), mday: f(raw.mday),
        mon: f(raw.mon), year: f(raw.year), ..RtcTime::default() };
    let century = f(raw.century);
    if century > BASE_CENTURY { tm.year += (century - BASE_CENTURY) * 100; }
    if tm.year <= YEAR_WINDOW { tm.year += 100; }
    tm.mon -= 1;
    tm
}

/// `mc146818_get_time`: `ETIMEDOUT` when no update-free window opens.
/// # C: O(timeout)
pub fn get_time<C: Cmos>(c: &mut C, century_reg: Option<u8>, timeout_ms: u32) -> Result<RtcTime, Errno> {
    let mut raw = RawTime::default();
    let ok = avoid_uip(c, timeout_ms, |c, seconds| {
        raw = RawTime { sec: seconds, min: c.read(RTC_MINUTES), hour: c.read(RTC_HOURS),
            mday: c.read(RTC_DAY_OF_MONTH), mon: c.read(RTC_MONTH), year: c.read(RTC_YEAR),
            century: century_reg.map_or(0, |r| c.read(r)), ctrl: c.read(RTC_CONTROL) };
    });
    if ok { Ok(decode_time(raw)) } else { Err(Errno::Etimedout) }
}

/// Register values `set_time` writes, in chip encoding.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RawSet { pub sec: u8, pub min: u8, pub hour: u8, pub mday: u8, pub mon: u8, pub year: u8, pub century: u8 }

/// `rtc_time` → register values; `EINVAL` past the chip's year range.
/// # C: O(1)
pub fn encode_time(tm: &RtcTime, has_century: bool, binary: bool) -> Result<RawSet, Errno> {
    let mut yrs = tm.year as u32;
    if yrs > 255 { return Err(Errno::Einval); }
    let mut century = 0u32;
    if has_century { century = (yrs + 1900) / 100; yrs %= 100; }
    if yrs > YEAR_MAX_NO_CENTURY { return Err(Errno::Einval); }
    if yrs >= 100 { yrs -= 100; }
    let enc = |v: u32| if binary { v as u8 } else { bin2bcd(v as u8) };
    Ok(RawSet { sec: enc(tm.sec as u32), min: enc(tm.min as u32), hour: enc(tm.hour as u32),
        mday: enc(tm.mday as u32), mon: enc(tm.mon as u32 + 1), year: enc(yrs), century: enc(century) })
}

/// `mc146818_set_time`: freeze updates (`SET`, divider reset or AMD bank
/// select clear), write every field, restore. # C: O(1)
pub fn set_time<C: Cmos>(c: &mut C, tm: &RtcTime, century_reg: Option<u8>, amd: bool) -> Result<(), Errno> {
    let binary = c.read(RTC_CONTROL) & RTC_DM_BINARY != 0;
    let v = encode_time(tm, century_reg.is_some(), binary)?;
    let save_control = c.read(RTC_CONTROL);
    c.write(RTC_CONTROL, save_control | RTC_SET);
    let save_freq = c.read(RTC_FREQ_SELECT);
    c.write(RTC_FREQ_SELECT, if amd { save_freq & !RTC_AMD_BANK_SELECT } else { save_freq | RTC_DIV_RESET2 });
    c.write(RTC_YEAR, v.year);
    c.write(RTC_MONTH, v.mon);
    c.write(RTC_DAY_OF_MONTH, v.mday);
    c.write(RTC_HOURS, v.hour);
    c.write(RTC_MINUTES, v.min);
    c.write(RTC_SECONDS, v.sec);
    if let Some(r) = century_reg { c.write(r, v.century); }
    c.write(RTC_CONTROL, save_control);
    c.write(RTC_FREQ_SELECT, save_freq);
    Ok(())
}
