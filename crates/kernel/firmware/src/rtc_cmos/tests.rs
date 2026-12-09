// MC146818 protocol against a modelled chip: BCD/binary decode, century and
// two-digit-year window, the SET freeze on write, alarm encode/decode, the
// reach limits per FADT extension, and interrupt-status handling.

use super::alarm::*;
use super::mc146818::*;
use alloc::string::String;
use alloc::vec::Vec;
use timekeeper::rtc::{time64_to_tm, tm_to_time64, RtcTime};

struct Chip { ram: [u8; 128], uip_reads: u32, writes: Vec<(u8, u8)> }

impl Default for Chip { fn default() -> Self { Self { ram: [0; 128], uip_reads: 0, writes: Vec::new() } } }

impl Cmos for Chip {
    fn read(&mut self, idx: u8) -> u8 {
        if idx == RTC_FREQ_SELECT && self.uip_reads > 0 { self.uip_reads -= 1; return self.ram[idx as usize] | RTC_UIP; }
        self.ram[idx as usize]
    }
    fn write(&mut self, idx: u8, val: u8) { self.ram[idx as usize] = val; self.writes.push((idx, val)); }
    fn udelay(&mut self, _us: u32) {}
}

fn bcd_chip(y: u8, mo: u8, d: u8, h: u8, mi: u8, s: u8, century: u8) -> Chip {
    let mut c = Chip::default();
    c.ram[RTC_CONTROL as usize] = RTC_24H;
    for (r, v) in [(RTC_YEAR, y), (RTC_MONTH, mo), (RTC_DAY_OF_MONTH, d), (RTC_HOURS, h), (RTC_MINUTES, mi), (RTC_SECONDS, s), (0x32, century)] {
        c.ram[r as usize] = bin2bcd(v);
    }
    c
}

#[test]
fn bcd_time_with_century_register_decodes() {
    let mut c = bcd_chip(26, 12, 9, 13, 45, 7, 20);
    let tm = get_time(&mut c, Some(0x32), GET_TIME_TIMEOUT_MS).unwrap();
    assert_eq!((tm.year, tm.mon, tm.mday, tm.hour, tm.min, tm.sec), (126, 11, 9, 13, 45, 7));
    assert_eq!((tm.wday, tm.yday, tm.isdst), (0, 0, 0), "day-of-week register ignored");
}

#[test]
fn two_digit_year_window_without_century() {
    let mut c = bcd_chip(69, 1, 1, 0, 0, 0, 0);
    assert_eq!(get_time(&mut c, None, 1).unwrap().year, 169, "69 → 2069");
    let mut c = bcd_chip(70, 1, 1, 0, 0, 0, 0);
    assert_eq!(get_time(&mut c, None, 1).unwrap().year, 70, "70 → 1970");
}

#[test]
fn binary_mode_reads_raw_values() {
    let mut c = Chip::default();
    c.ram[RTC_CONTROL as usize] = RTC_DM_BINARY | RTC_24H;
    c.ram[RTC_YEAR as usize] = 26; c.ram[RTC_MONTH as usize] = 2; c.ram[RTC_DAY_OF_MONTH as usize] = 28;
    c.ram[RTC_HOURS as usize] = 23; c.ram[RTC_MINUTES as usize] = 59; c.ram[RTC_SECONDS as usize] = 58;
    let tm = get_time(&mut c, None, 1).unwrap();
    assert_eq!((tm.year, tm.mon, tm.mday, tm.hour, tm.min, tm.sec), (126, 1, 28, 23, 59, 58));
}

#[test]
fn update_in_progress_is_waited_out_then_times_out() {
    let mut c = bcd_chip(26, 1, 1, 0, 0, 1, 20);
    c.uip_reads = 5;
    assert!(get_time(&mut c, Some(0x32), GET_TIME_TIMEOUT_MS).is_ok());
    c.uip_reads = u32::MAX;
    assert_eq!(get_time(&mut c, Some(0x32), 1), Err(syscall::Errno::Etimedout));
}

#[test]
fn set_time_freezes_updates_and_round_trips() {
    let mut c = bcd_chip(0, 1, 1, 0, 0, 0, 19);
    let freq = 0x26;
    c.ram[RTC_FREQ_SELECT as usize] = freq;
    let tm = time64_to_tm(1_796_819_696);
    set_time(&mut c, &tm, Some(0x32), false).unwrap();
    assert_eq!(c.writes.first(), Some(&(RTC_CONTROL, RTC_24H | RTC_SET)), "SET first");
    assert_eq!(c.writes[1], (RTC_FREQ_SELECT, freq | RTC_DIV_RESET2), "divider held in reset");
    assert_eq!(c.writes.last(), Some(&(RTC_FREQ_SELECT, freq)), "divider restored last");
    assert_eq!(c.ram[RTC_CONTROL as usize], RTC_24H, "SET cleared");
    assert_eq!(c.ram[0x32], 0x20, "century 20 in BCD");
    let back = get_time(&mut c, Some(0x32), 1).unwrap();
    assert_eq!(tm_to_time64(&back), 1_796_819_696);
}

#[test]
fn amd_set_time_clears_bank_select_instead_of_divider_reset() {
    let mut c = bcd_chip(26, 1, 1, 0, 0, 0, 20);
    c.ram[RTC_FREQ_SELECT as usize] = 0x26 | RTC_AMD_BANK_SELECT;
    set_time(&mut c, &time64_to_tm(0), None, true).unwrap();
    assert_eq!(c.writes[1], (RTC_FREQ_SELECT, 0x26));
}

#[test]
fn set_time_rejects_years_the_chip_cannot_hold() {
    let mut tm = time64_to_tm(0);
    tm.year = 256;
    assert_eq!(encode_time(&tm, true, false), Err(syscall::Errno::Einval));
    tm.year = 170;
    assert_eq!(encode_time(&tm, false, false), Err(syscall::Errno::Einval), "2070 needs a century register");
    assert!(encode_time(&tm, true, false).is_ok());
    tm.year = 169;
    assert_eq!(encode_time(&tm, false, true).map(|v| v.year), Ok(69));
}

#[test]
fn alarm_decode_bcd_dont_care_and_extensions() {
    let regs = AlarmRegs { day: 0x0d, mon: 0x0e };
    let a = decode_alarm(0x30, 0xc0, 0x23, 0x09, 0x12, RTC_AIE | RTC_24H, regs);
    assert_eq!((a.time.sec, a.time.min, a.time.hour, a.time.mday, a.time.mon), (30, -1, 23, 9, 11));
    assert_eq!((a.enabled, a.pending), (1, 0));
    let a = decode_alarm(0x30, 0x00, 0x00, 0x00, 0x00, RTC_24H, AlarmRegs::default());
    assert_eq!((a.time.mday, a.time.mon, a.time.year, a.enabled), (-1, -1, -1, 0));
    let a = decode_alarm(0x30, 0x00, 0x00, 0x00, 0x00, RTC_24H, regs);
    assert_eq!((a.time.mday, a.time.mon), (-1, -1), "zero day/month registers mean unset");
}

#[test]
fn alarm_encode_marks_out_of_range_fields_dont_care() {
    let mut t = RtcTime { sec: 5, min: 6, hour: 7, mday: 8, mon: 8, year: 126, ..RtcTime::default() };
    assert_eq!(encode_alarm(&t, false), [0x09, 0x08, 0x07, 0x06, 0x05]);
    t.hour = 24;
    assert_eq!(encode_alarm(&t, false)[2], 0xff);
    assert_eq!(encode_alarm(&t, true)[2], 24);
}

#[test]
fn alarm_reach_depends_on_the_fadt_extensions() {
    let now = time64_to_tm(1_796_819_696);
    let at = |d: i64| time64_to_tm(1_796_819_696 + d);
    let none = AlarmRegs::default();
    assert!(validate_alarm(&now, &at(86_399), none).is_ok());
    assert_eq!(validate_alarm(&now, &at(86_400), none), Err(syscall::Errno::Einval));
    let day = AlarmRegs { day: 0x0d, mon: 0 };
    assert!(validate_alarm(&now, &at(86_400 * 20), day).is_ok());
    assert_eq!(validate_alarm(&now, &at(86_400 * 40), day), Err(syscall::Errno::Einval));
    let year = AlarmRegs { day: 0x0d, mon: 0x0e };
    assert!(validate_alarm(&now, &at(86_400 * 300), year).is_ok());
    assert_eq!(validate_alarm(&now, &at(86_400 * 400), year), Err(syscall::Errno::Einval));
}

#[test]
fn write_alarm_masks_then_reenables_and_service_makes_it_oneshot() {
    let mut c = bcd_chip(26, 1, 1, 0, 0, 0, 20);
    let regs = AlarmRegs { day: 0x0d, mon: 0 };
    write_alarm(&mut c, [0x01, 0x02, 0x03, 0x04, 0x05], true, regs).unwrap();
    assert_eq!((c.ram[RTC_HOURS_ALARM as usize], c.ram[RTC_MINUTES_ALARM as usize], c.ram[RTC_SECONDS_ALARM as usize]), (0x03, 0x04, 0x05));
    assert_eq!(c.ram[0x0d], 0x02);
    assert_eq!(c.ram[0x0e], 0, "no month register written");
    assert_ne!(c.ram[RTC_CONTROL as usize] & RTC_AIE, 0);
    c.ram[RTC_INTR_FLAGS as usize] = RTC_IRQF | RTC_AIE;
    assert_eq!(service(&mut c), RTC_IRQF | RTC_AIE);
    assert_eq!(c.ram[RTC_CONTROL as usize] & RTC_AIE, 0, "alarm is one-shot");
    c.ram[RTC_INTR_FLAGS as usize] = RTC_IRQF | RTC_UIE;
    assert_eq!(service(&mut c), 0, "update source not enabled: not ours");
}

#[test]
fn pending_events_requires_an_enabled_source() {
    assert_eq!(pending_events(RTC_IRQF | RTC_AIE, RTC_AIE), RTC_IRQF | RTC_AIE);
    assert_eq!(pending_events(RTC_IRQF | RTC_AIE, 0), 0);
    assert_eq!(pending_events(RTC_IRQF, RTC_IRQMASK), 0);
}

#[test]
fn proc_lines_match_the_driver_layout() {
    let mut s = String::new();
    super::proc_lines(&mut s, RTC_24H, RTC_VRT, 1024);
    assert_eq!(s, "periodic_IRQ\t: no\nupdate_IRQ\t: no\nHPET_emulated\t: no\nBCD\t\t: yes\nDST_enable\t: no\nperiodic_freq\t: 1024\nbatt_status\t: okay\n");
}
