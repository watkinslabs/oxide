// Hosted coverage of the RTC class: a modelled device (thread-local clock
// and alarm registers) under a recording `Env`.
//
// Module manifest:
// - `ioctl`: command set, permission ladder, errno ordering, layouts.
// - `attrs`: sysfs attribute set, rendering and writes; `/proc/driver/rtc`.
// - `uie`: polled update emulation and the periodic overrun count.
// - `timerq`: alarm and alarm-driven update events through the timer queue.

mod attrs;
mod ioctl;
mod timerq;
mod uie;

use core::cell::{Cell, RefCell};
use std::vec::Vec;
use syscall::Errno;
use timekeeper::rtc::{time64_to_tm, tm_to_time64, RtcDevice, RtcOps, RtcTime, RtcWkalrm, FEATURE_ALARM};

use crate::dev::UserIo;
use crate::state::{ClassState, Env};

/// Modelled hardware: the clock, the alarm registers and what was written.
pub struct Hw { pub now: Cell<i64>, pub alarm: Cell<Option<RtcWkalrm>>, pub irq_en: Cell<bool>, pub sets: Cell<u32>, pub fail_read: Cell<bool> }

std::thread_local! {
    pub static HW: Hw = const { Hw { now: Cell::new(NOW), alarm: Cell::new(None), irq_en: Cell::new(false), sets: Cell::new(0), fail_read: Cell::new(false) } };
}

/// 2026-12-09 12:34:56 UTC.
pub const NOW: i64 = 1_796_819_696;

fn hw_read() -> Result<RtcTime, Errno> {
    HW.with(|h| if h.fail_read.get() { Err(Errno::Eio) } else { Ok(time64_to_tm(h.now.get())) })
}
fn hw_set(tm: &RtcTime) -> Result<(), Errno> { HW.with(|h| { h.now.set(tm_to_time64(tm)); h.sets.set(h.sets.get() + 1); }); Ok(()) }
fn hw_read_alarm(a: &mut RtcWkalrm) -> Result<(), Errno> {
    HW.with(|h| if let Some(v) = h.alarm.get() { *a = v; });
    Ok(())
}
fn hw_set_alarm(a: &RtcWkalrm) -> Result<(), Errno> { HW.with(|h| { h.alarm.set(Some(*a)); h.irq_en.set(a.enabled != 0); }); Ok(()) }
fn hw_irq(en: bool) -> Result<(), Errno> { HW.with(|h| h.irq_en.set(en)); Ok(()) }
fn hw_proc(out: &mut dyn core::fmt::Write) { let _ = out.write_str("driver\t: line\n"); }

/// Device with alarm and update interrupt (CMOS-like).
pub fn alarm_dev() -> RtcDevice {
    let ops = RtcOps { read_time: hw_read, set_time: Some(hw_set), read_alarm: Some(hw_read_alarm),
        set_alarm: Some(hw_set_alarm), alarm_irq_enable: Some(hw_irq), proc: Some(hw_proc) };
    let mut d = RtcDevice::new("rtc_cmos", "rtc_cmos", ops);
    d.features = d.registered_features();
    d
}

/// Device without alarm (EFI-like).
pub fn plain_dev() -> RtcDevice {
    let ops = RtcOps { read_time: hw_read, set_time: Some(hw_set), read_alarm: None, set_alarm: None,
        alarm_irq_enable: None, proc: None };
    let mut d = RtcDevice::new("rtc-efi", "rtc-efi.0", ops).without(FEATURE_ALARM);
    d.features = d.registered_features();
    d
}

/// Deferred work the interface asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ev { Wake, IrqWork, UieTask(u32), UieTimer(u32, u64), UieCancel, Pie(u32, u64), PieCancel }

#[derive(Default)]
pub struct Rec { pub ev: RefCell<Vec<Ev>>, pub mono: Cell<u64> }

impl Rec {
    pub fn take(&self) -> Vec<Ev> { core::mem::take(&mut *self.ev.borrow_mut()) }
    fn push(&self, e: Ev) { self.ev.borrow_mut().push(e); }
}

impl Env for Rec {
    fn wake(&self, _id: usize) { self.push(Ev::Wake); }
    fn schedule_irqwork(&self, _id: usize) { self.push(Ev::IrqWork); }
    fn schedule_uie_task(&self, _id: usize, gen: u32) { self.push(Ev::UieTask(gen)); }
    fn arm_uie_timer(&self, _id: usize, gen: u32, d: u64) { self.push(Ev::UieTimer(gen, d)); }
    fn cancel_uie_timer(&self, _id: usize) { self.push(Ev::UieCancel); }
    fn arm_pie(&self, _id: usize, gen: u32, d: u64) { self.push(Ev::Pie(gen, d)); }
    fn cancel_pie(&self, _id: usize) { self.push(Ev::PieCancel); }
    fn monotonic_ns(&self) -> u64 { self.mono.get() }
}

/// User memory: a byte buffer at address `BASE`; anything else faults.
pub struct Mem { pub buf: Vec<u8> }
pub const BASE: usize = 0x1000;

impl Mem {
    pub fn new(len: usize) -> Self { Self { buf: std::vec![0; len] } }
}

impl UserIo for Mem {
    fn copy_in(&mut self, addr: usize, b: &mut [u8]) -> Result<(), Errno> {
        if addr != BASE || b.len() > self.buf.len() { return Err(Errno::Efault); }
        b.copy_from_slice(&self.buf[..b.len()]);
        Ok(())
    }
    fn copy_out(&mut self, addr: usize, b: &[u8]) -> Result<(), Errno> {
        if addr != BASE || b.len() > self.buf.len() { return Err(Errno::Efault); }
        self.buf[..b.len()].copy_from_slice(b);
        Ok(())
    }
}

pub fn state(dev: &RtcDevice) -> ClassState { ClassState::new(0, dev.irq_freq) }
