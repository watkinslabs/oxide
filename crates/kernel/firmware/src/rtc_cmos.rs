// `rtc_cmos`: the PC motherboard MC146818-compatible clock behind ports
// 0x70/0x71, with the FADT century and alarm-extension registers.
//
// Module manifest:
// - `mc146818`: register map, update-in-progress guard, time read/write.
// - `alarm`: alarm registers, AIE enable, interrupt status decode.
// - `tests`: the protocol against a modelled chip.
//
// The alarm feature exists once IRQ 8 is routed (`attach_irq`): without the
// line the class emulates update events and reports no alarm.

pub mod alarm;
pub mod mc146818;

use core::sync::atomic::{AtomicUsize, Ordering};
use sync::{Devices, Spinlock};
use syscall::Errno;
use timekeeper::rtc::{RtcDevice, RtcOps, RtcTime, RtcWkalrm, FEATURE_ALARM};

use alarm::AlarmRegs;
use mc146818::*;

/// Driver and parent device name (non-PNP platform device).
pub const NAME: &str = "rtc_cmos";
/// ISA interrupt line of the CMOS clock.
pub const RTC_IRQ: u8 = 8;
/// CMOS index and data ports.
const RTC_PORT_INDEX: u64 = 0x70;
const RTC_PORT_DATA: u64 = 0x71;
const PORT_WIDTH_BITS: u64 = 8;
/// Periodic rate the chip is programmed to at probe.
pub const PERIODIC_FREQ: u32 = 1024;
/// Bounded spin per microsecond of delay when the clock is not yet running.
const SPIN_PER_US: u32 = 64;

/// `rtc_lock`: serializes the index/data port pair, including from IRQ 8.
static RTC_LOCK: Spinlock<(), Devices> = Spinlock::new(());
/// `rtcN` index of the registered device, `usize::MAX` before registration.
static RTC_INDEX: AtomicUsize = AtomicUsize::new(usize::MAX);

struct Ports;

impl Cmos for Ports {
    fn read(&mut self, idx: u8) -> u8 {
        let _ = hal_x86_64::io::operation_region_access(RTC_PORT_INDEX, PORT_WIDTH_BITS, Some(u64::from(idx)));
        hal_x86_64::io::operation_region_access(RTC_PORT_DATA, PORT_WIDTH_BITS, None).unwrap_or(0) as u8
    }
    fn write(&mut self, idx: u8, val: u8) {
        let _ = hal_x86_64::io::operation_region_access(RTC_PORT_INDEX, PORT_WIDTH_BITS, Some(u64::from(idx)));
        let _ = hal_x86_64::io::operation_region_access(RTC_PORT_DATA, PORT_WIDTH_BITS, Some(u64::from(val)));
    }
    fn udelay(&mut self, us: u32) {
        let start = timekeeper::raw_monotonic_ns();
        for _ in 0..us.saturating_mul(SPIN_PER_US) {
            if timekeeper::raw_monotonic_ns().wrapping_sub(start) >= u64::from(us) * 1000 { break; }
            core::hint::spin_loop();
        }
    }
}

/// Run `f` on the chip with the register lock held and interrupts masked.
fn locked<R>(f: impl FnOnce(&mut Ports) -> R) -> R {
    let _g = RTC_LOCK.lock_irqsave::<hal_x86_64::X86IrqGate>();
    f(&mut Ports)
}

fn regs() -> crate::acpi::fadt::rtc::RtcRegisters { crate::acpi::fadt::rtc::registers().sanitized() }
fn alarm_regs() -> AlarmRegs { let r = regs(); AlarmRegs { day: r.day_alarm, mon: r.month_alarm } }

fn amd_register_a() -> bool {
    use hal_x86_64::cpucaps::Vendor;
    matches!(hal_x86_64::cpucaps::ident().vendor, Vendor::Amd | Vendor::Hygon)
}

/// Report interrupt causes found while changing enables.
fn report(events: u8) { if events != 0 { timekeeper::rtc::update_irq(RTC_INDEX.load(Ordering::Acquire)); } }

fn read_time() -> Result<RtcTime, Errno> {
    let century = regs().century_reg();
    locked(|c| get_time(c, century, GET_TIME_TIMEOUT_MS))
}

fn set_time(tm: &RtcTime) -> Result<(), Errno> {
    let (century, amd) = (regs().century_reg(), amd_register_a());
    locked(|c| mc146818::set_time(c, tm, century, amd))
}

fn read_alarm(a: &mut RtcWkalrm) -> Result<(), Errno> {
    let r = alarm_regs();
    *a = locked(|c| alarm::read_alarm(c, r))?;
    Ok(())
}

fn set_alarm(a: &RtcWkalrm) -> Result<(), Errno> {
    let r = alarm_regs();
    let now = read_time().unwrap_or_default();
    alarm::validate_alarm(&now, &a.time, r)?;
    let binary = locked(|c| c.read(RTC_CONTROL)) & RTC_DM_BINARY != 0;
    let v = alarm::encode_alarm(&a.time, binary);
    let ev = locked(|c| alarm::write_alarm(c, v, a.enabled != 0, r))?;
    report(ev);
    Ok(())
}

fn alarm_irq_enable(enabled: bool) -> Result<(), Errno> {
    let ev = locked(|c| if enabled { alarm::irq_enable(c, RTC_AIE) } else { alarm::irq_disable(c, RTC_AIE) });
    report(ev);
    Ok(())
}

/// Driver lines for `/proc/driver/rtc`. # C: O(1)
pub fn proc_lines(out: &mut dyn core::fmt::Write, ctrl: u8, valid: u8, freq: u32) {
    let yn = |b: bool| if b { "yes" } else { "no" };
    let _ = write!(out, "periodic_IRQ\t: {}\nupdate_IRQ\t: {}\nHPET_emulated\t: no\nBCD\t\t: {}\nDST_enable\t: {}\nperiodic_freq\t: {}\nbatt_status\t: {}\n",
        yn(ctrl & RTC_PIE != 0), yn(ctrl & RTC_UIE != 0), yn(ctrl & RTC_DM_BINARY == 0),
        yn(ctrl & RTC_DST_EN != 0), freq, if valid & RTC_VRT != 0 { "okay" } else { "dead" });
}

fn proc(out: &mut dyn core::fmt::Write) {
    let (ctrl, valid) = locked(|c| (c.read(RTC_CONTROL), c.read(RTC_VALID)));
    proc_lines(out, ctrl, valid, PERIODIC_FREQ);
}

/// `rtc_cmos` operations.
pub const OPS: RtcOps = RtcOps {
    read_time, set_time: Some(set_time), read_alarm: Some(read_alarm), set_alarm: Some(set_alarm),
    alarm_irq_enable: Some(alarm_irq_enable), proc: Some(proc),
};

/// Probe: the chip answers within an update cycle; program the 1024 Hz
/// periodic rate and mask every interrupt source. The alarm feature waits
/// for [`attach_irq`]. # C: O(UIP wait)
pub fn probe() -> Option<RtcDevice> {
    if !locked(|c| avoid_uip(c, GET_TIME_TIMEOUT_MS, |_, _| {})) { return None; }
    locked(|c| {
        c.write(RTC_FREQ_SELECT, RTC_REF_CLCK_32KHZ | RTC_RATE_1024HZ);
        let _ = alarm::irq_disable(c, RTC_PIE | RTC_AIE | RTC_UIE);
    });
    Some(RtcDevice::new(NAME, NAME, OPS).without(FEATURE_ALARM).with_irq_freq(PERIODIC_FREQ as i32))
}

/// Record the `rtcN` index the probe registered as. # C: O(1)
pub fn set_index(n: usize) -> usize { RTC_INDEX.store(n, Ordering::Release); n }

/// IRQ 8 is routed: the alarm feature becomes available when the chip runs
/// in 24-hour mode (the only mode the alarm path supports). # C: O(1)
pub fn attach_irq() -> bool {
    let n = RTC_INDEX.load(Ordering::Acquire);
    let Some(dev) = timekeeper::rtc::device(n) else { return false; };
    if locked(|c| c.read(RTC_CONTROL)) & RTC_24H == 0 { return false; }
    timekeeper::rtc::set_features(n, dev.features | (1 << FEATURE_ALARM))
}

/// Whether a CMOS clock registered. # C: O(1)
pub fn registered() -> bool { RTC_INDEX.load(Ordering::Acquire) != usize::MAX }

/// IRQ 8 service: acknowledge, report the causes. # C: O(1)
/// # Ctx: hard IRQ
pub fn interrupt() -> bool {
    let ev = locked(alarm::service);
    report(ev);
    ev != 0
}

#[cfg(test)]
#[path = "rtc_cmos/tests.rs"]
mod tests;
