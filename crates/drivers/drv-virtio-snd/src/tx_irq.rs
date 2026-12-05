//! TX-queue interrupt: the hard-IRQ callback queues one process-context work
//! item, which reaps completed playback messages and reports elapsed periods
//! to the sound core (period-elapsed needs the core's sleepable context, so
//! it never runs in the interrupt itself).

use core::sync::atomic::{AtomicBool, Ordering};

static QUEUED: AtomicBool = AtomicBool::new(false);

/// Claim the right to queue the work; false while one is already queued.
/// # C: O(1)
fn claim() -> bool { !QUEUED.swap(true, Ordering::AcqRel) }

/// The work item is running: a completion from here on queues it again.
/// # C: O(1)
fn release() { QUEUED.store(false, Ordering::Release); }

/// TXQ MSI-X / INTx callback. # C: O(1)
/// # Ctx: hard IRQ
pub fn tx_interrupt() {
    if claim() && !sched::live::queue_work(tx_work, 0) { release(); }
}

fn tx_work(_arg: usize) {
    release();
    crate::pcm::tx_complete();
}

#[cfg(test)]
#[path = "tests/tx_irq.rs"]
mod tests;
