// Stream-interrupt bookkeeping between the hard-IRQ handler and the
// process-context work that reports elapsed periods to the sound core. The
// handler acknowledges each stream's buffer-completion status and records the
// descriptor; one queued work item drains every recorded descriptor, and a
// completion that lands while it runs queues it again.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::uapi::SD_INT_COMPLETE;

/// The stream status latched a buffer completion (one period's IOC entry).
/// # C: O(1)
pub const fn completed(sd_status: u8) -> bool { sd_status as u32 & SD_INT_COMPLETE != 0 }

/// Descriptors with an unreported completion, and whether the work item that
/// reports them is already queued.
#[derive(Default)]
pub struct Pending {
    mask: AtomicU32,
    queued: AtomicBool,
}

impl Pending {
    /// # C: O(1)
    pub const fn new() -> Self { Self { mask: AtomicU32::new(0), queued: AtomicBool::new(false) } }

    /// Record completions for the descriptors in `bits`; true when the caller
    /// must queue the work item. # C: O(1)
    /// # Ctx: hard IRQ
    pub fn note(&self, bits: u32) -> bool {
        if bits == 0 { return false; }
        self.mask.fetch_or(bits, Ordering::AcqRel);
        !self.queued.swap(true, Ordering::AcqRel)
    }

    /// The work item could not be queued: the next completion retries. # C: O(1)
    pub fn unqueue(&self) { self.queued.store(false, Ordering::Release); }

    /// Claim every recorded descriptor. The queued flag clears first, so a
    /// completion recorded after the claim queues the work again. # C: O(1)
    pub fn take(&self) -> u32 {
        self.queued.store(false, Ordering::Release);
        self.mask.swap(0, Ordering::AcqRel)
    }
}

/// PCM device numbers, in order, whose descriptor index (`indices[device]`)
/// is in `mask`. # C: O(devices)
pub fn devices(mask: u32, indices: &[u8]) -> impl Iterator<Item = u32> + '_ {
    indices.iter().enumerate()
        .filter(move |(_, index)| u32::from(**index) < u32::BITS && mask & (1u32 << **index) != 0)
        .map(|(device, _)| device as u32)
}

#[cfg(test)]
#[path = "tests/period.rs"]
mod tests;
