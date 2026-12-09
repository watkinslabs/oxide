//! Hosted builds: no workqueue, timer thread or device node. Deferred work
//! is dropped; tests drive the interface with their own `Env`.

use crate::state::Env;

/// Platform services singleton.
pub struct Platform;
/// # C: O(1)
pub static ENV: Platform = Platform;

impl Env for Platform {
    fn wake(&self, _id: usize) {}
    fn schedule_irqwork(&self, _id: usize) {}
    fn schedule_uie_task(&self, _id: usize, _gen: u32) {}
    fn arm_uie_timer(&self, _id: usize, _gen: u32, _delay_ns: u64) {}
    fn cancel_uie_timer(&self, _id: usize) {}
    fn arm_pie(&self, _id: usize, _gen: u32, _deadline_ns: u64) {}
    fn cancel_pie(&self, _id: usize) {}
    fn monotonic_ns(&self) -> u64 { 0 }
}

/// # C: O(1)
pub fn init() {}
/// # C: O(1)
pub fn publish(_id: usize, _dev: &timekeeper::rtc::RtcDevice) {}
/// # C: O(1)
pub fn irq(id: usize) { crate::class::run_irqwork(id); }
