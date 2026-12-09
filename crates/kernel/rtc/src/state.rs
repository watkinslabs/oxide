//! Per-device class state (`struct rtc_device` minus identity and ops, which
//! the RTC owner keeps) and the platform services the interface needs.

use crate::uapi::{DEFAULT_MAX_USER_FREQ, RTC_COUNT_SHIFT, RTC_IRQF};

/// One `rtc_timer`: absolute expiry in nanoseconds since the epoch.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RtcTimer { pub enabled: bool, pub expires: i64, pub period: i64 }

/// The two timers on a device's queue.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Which { Aie, Uie }

/// Class state of one device. One lock serializes it with the driver
/// operations (the class `ops_lock`).
#[derive(Clone, Debug)]
pub struct ClassState {
    pub id: usize,
    /// Pending events for `read(2)`: count << 8 | `RTC_IRQF` | kind.
    pub irq_data: u64,
    /// Exclusive open.
    pub busy: bool,
    pub irq_freq: i32,
    pub max_user_freq: i32,
    pub pie_enabled: bool,
    /// Periodic emulation: next expiry (monotonic ns) and arm generation.
    pub pie_expires: u64,
    pub pie_gen: u32,
    /// Alarm and alarm-driven update timers (the device timer queue).
    pub aie: RtcTimer,
    pub uie_rt: RtcTimer,
    /// Polled update emulation.
    pub uie_irq_active: bool,
    pub stop_uie_polling: bool,
    pub uie_task_active: bool,
    pub uie_timer_active: bool,
    pub oldsecs: i32,
    /// Emulation generation; a task or timer from an older one exits.
    pub uie_gen: u32,
}

impl ClassState {
    /// Fresh class device starting at the driver's periodic rate. # C: O(1)
    pub const fn new(id: usize, irq_freq: i32) -> Self {
        Self {
            id, irq_data: 0, busy: false, irq_freq, max_user_freq: DEFAULT_MAX_USER_FREQ,
            pie_enabled: false, pie_expires: 0, pie_gen: 0,
            aie: RtcTimer { enabled: false, expires: 0, period: 0 },
            uie_rt: RtcTimer { enabled: false, expires: 0, period: 0 },
            uie_irq_active: false, stop_uie_polling: false, uie_task_active: false, uie_timer_active: false,
            oldsecs: 0, uie_gen: 0,
        }
    }

    /// Timer `w`. # C: O(1)
    pub fn timer(&mut self, w: Which) -> &mut RtcTimer { match w { Which::Aie => &mut self.aie, Which::Uie => &mut self.uie_rt } }

    /// Earliest enabled timer, alarm first on a tie. # C: O(1)
    pub fn next(&self) -> Option<Which> {
        match (self.aie.enabled, self.uie_rt.enabled) {
            (true, true) => Some(if self.uie_rt.expires < self.aie.expires { Which::Uie } else { Which::Aie }),
            (true, false) => Some(Which::Aie),
            (false, true) => Some(Which::Uie),
            (false, false) => None,
        }
    }

    /// `rtc_handle_legacy_irq`: accumulate `num` events of `mode`. # C: O(1)
    pub fn post(&mut self, num: u64, mode: u8) {
        self.irq_data = self.irq_data.wrapping_add(num << RTC_COUNT_SHIFT) | u64::from(RTC_IRQF | mode);
    }
}

/// Deferred-execution and wakeup services. Kernel builds back them with the
/// workqueue, the timer kthread and the device wait queue.
pub trait Env {
    /// Waiters on the device (read/poll/SIGIO) after an event. Called with
    /// the class lock held.
    fn wake(&self, id: usize);
    /// Queue timer-queue expiry (`irqwork`).
    fn schedule_irqwork(&self, id: usize);
    /// Queue one update-emulation poll for generation `gen`.
    fn schedule_uie_task(&self, id: usize, gen: u32);
    /// Arm the update-emulation re-poll `delay_ns` from now.
    fn arm_uie_timer(&self, id: usize, gen: u32, delay_ns: u64);
    /// Cancel the update-emulation timer.
    fn cancel_uie_timer(&self, id: usize);
    /// Arm the periodic emulation at absolute monotonic `deadline_ns`.
    fn arm_pie(&self, id: usize, gen: u32, deadline_ns: u64);
    /// Cancel the periodic emulation.
    fn cancel_pie(&self, id: usize);
    /// Current timer-wheel clock (raw monotonic nanoseconds).
    fn monotonic_ns(&self) -> u64;
}
