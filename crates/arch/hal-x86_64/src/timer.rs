use hal::{Nanos, TimerOps};

// ---------------------------------------------------------------------------
// TimerOps (`20§12`)
// ---------------------------------------------------------------------------

/// Read the legacy CMOS/RTC wall clock (ports 0x70 index / 0x71 data) and
/// return seconds since the Unix epoch. Used to initialise CLOCK_REALTIME at
/// boot (Linux `read_persistent_clock64` / `mach_get_cmos_time`). Without it
/// the wall clock starts at 1970, so PAM/shadow account checks see every
/// account's password date as "in the future" and TLS/timers/mtimes are wrong.
/// QEMU presents the host time here. Returns 0 if the year reads implausibly.
/// # C: O(1) (a bounded UIP spin)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub fn read_rtc_unix_secs() -> u64 {
    const RTC_INDEX: u64 = 0x70;
    const RTC_DATA: u64 = 0x71;
    // Legacy CMOS RTC index/data ports; side-effect-tolerable byte accesses.
    {
        let rd = |r: u8| -> u8 {
            let _ = crate::io::operation_region_access(RTC_INDEX, 8, Some(u64::from(r)));
            crate::io::operation_region_access(RTC_DATA, 8, None).unwrap_or(0) as u8
        };
        // Wait out an update-in-progress for a torn-read-free snapshot (bounded).
        let mut spins = 0u32;
        while rd(0x0A) & 0x80 != 0 { spins += 1; if spins > 2_000_000 { break; } }
        let statusb = rd(0x0B);
        let (mut sec, mut min, mut hour) = (rd(0x00), rd(0x02), rd(0x04));
        let (mut day, mut mon, mut yr) = (rd(0x07), rd(0x08), rd(0x09));
        let mut cent = rd(0x32);
        let is_bcd = (statusb & 0x04) == 0;
        let is_12h = (statusb & 0x02) == 0;
        let pm = is_12h && (hour & 0x80) != 0;
        hour &= 0x7F;
        if is_bcd {
            let c = |v: u8| (v & 0x0F) + ((v >> 4) * 10);
            sec = c(sec); min = c(min); hour = c(hour);
            day = c(day); mon = c(mon); yr = c(yr);
            cent = if cent != 0 { c(cent) } else { 0 };
        }
        let mut hour = hour as u64;
        if is_12h { if pm && hour != 12 { hour += 12; } else if !pm && hour == 12 { hour = 0; } }
        let year: u64 = if cent >= 19 { cent as u64 * 100 + yr as u64 }
                        else { 2000 + yr as u64 };
        if !(1971..=2200).contains(&year) { return 0; }
        // days_from_civil (Hinnant): days since 1970-01-01.
        let m = mon as u64;
        let y = if m <= 2 { year - 1 } else { year };
        let era = y / 400;
        let yoe = y - era * 400;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day as u64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146097 + doe - 719468;
        days * 86400 + hour * 3600 + min as u64 * 60 + sec as u64
    }
}

pub struct X86TimerOps;

impl TimerOps for X86TimerOps {
    /// Current clocksource (`20§12`). # C: O(1)
    fn monotonic_ns() -> Nanos { Nanos(crate::clocksource::monotonic_ns()) }

    /// # SAFETY: writes `IA32_TSC_DEADLINE` MSR via `wrmsr`; caller
    /// owns LVT timer setup per `23§4` (one-shot, vector pre-bound).
    /// # C: O(1)
    unsafe fn set_oneshot(deadline_ns: Nanos) -> bool {
        let khz = crate::clocksource::tsc_khz();
        if khz == 0 { return false; }
        #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
        {
        // The API is CLOCK_MONOTONIC absolute time, but the MSR is an
        // absolute TSC compare. Convert the remaining interval and add it to
        // the current TSC, as Linux's clockevent path does. Direct conversion
        // loses the TSC boot offset and can arm an already-expired deadline.
        let delta_ns = deadline_ns.0.saturating_sub(Self::monotonic_ns().0);
        let cycles = ((delta_ns as u128).saturating_mul(khz as u128)
            / 1_000_000).min(u64::MAX as u128) as u64;
        let target = crate::clocksource::hw::tsc().saturating_add(cycles.max(1));
        // SAFETY: IA32_TSC_DEADLINE is valid after LAPIC LVT enters deadline mode.
        unsafe { crate::cpu::wrmsr(crate::msr::IA32_TSC_DEADLINE, target); }
        true
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
        { let _ = deadline_ns; true }
    }

    /// # C: O(1)
    fn freq_khz() -> u32 { crate::clocksource::tsc_khz() }
}
