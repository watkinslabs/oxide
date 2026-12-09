//! Per-controller NAPI ownership: the hard IRQ schedules the poll, only a
//! scheduled controller is polled, and completion hands ownership back to the
//! interrupt (Linux `napi_schedule_prep` / `napi_complete_done`).
//!
//! NET_RX runs every registered driver poll on every pass, including passes
//! raised by loopback traffic. A controller its IRQ did not schedule must not
//! be touched there: its causes are still unmasked, and on an 82574 in MSI-X
//! mode an ICR read with IMS set does not clear ICR, so an unscheduled
//! completion saw a cause on every pass and re-raised NET_RX forever.

use core::sync::atomic::{AtomicBool, Ordering};

/// Outcome of one [`Napi::poll`] pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Not scheduled: the controller was not touched.
    Skip,
    /// Still owned: raise NET_RX again.
    Again,
    /// Ownership returned to the IRQ: the caller unmasks the device causes.
    Rearm,
}

/// Scheduled bit of one controller's poll. # C: O(1)
pub(crate) struct Napi { sched: AtomicBool }

impl Napi {
    /// # C: O(1)
    pub(crate) const fn new() -> Self { Self { sched: AtomicBool::new(false) } }

    /// Hard IRQ: claim the poll for a nonzero `cause`. True = caller masks the
    /// device causes and raises NET_RX. # Ctx: hard IRQ # C: O(1)
    pub(crate) fn schedule(&self, cause: u32) -> bool {
        cause != 0 && self.sched.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// NET_RX: true only when this controller's IRQ scheduled the poll.
    /// # Ctx: NET_RX bottom half # C: O(1)
    pub(crate) fn owned(&self) -> bool { self.sched.load(Ordering::Acquire) }

    /// Finish a drained poll. `icr` is the cause register read while the
    /// device is masked. Nonzero = a poll is still owed and ownership stays
    /// here; zero = ownership returns to the IRQ and the caller unmasks.
    /// # Ctx: NET_RX bottom half # C: O(1)
    pub(crate) fn complete(&self, icr: u32) -> bool {
        if icr != 0 { return true; }
        self.sched.store(false, Ordering::Release);
        false
    }

    /// One NET_RX pass over this controller. `drain` delivers received frames
    /// and returns whether the ring still holds completed descriptors;
    /// `masked_icr` reads the cause register. Neither runs unless the IRQ
    /// scheduled this poll. # Ctx: NET_RX bottom half # C: O(drain)
    pub(crate) fn poll(&self, drain: impl FnOnce() -> bool, masked_icr: impl FnOnce() -> u32) -> Step {
        if !self.owned() { return Step::Skip; }
        if drain() { return Step::Again; }
        if self.complete(masked_icr()) { Step::Again } else { Step::Rearm }
    }

    /// Endpoint claim/release. # C: O(1)
    pub(crate) fn reset(&self) { self.sched.store(false, Ordering::Release); }
}

#[cfg(test)]
#[path = "tests/napi.rs"]
mod tests;
