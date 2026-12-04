//! NT dispatcher lock and atomic wait-all acquisition.
//!
//! A wait for all of several objects is satisfied in one step: every object
//! is tested and, only when all are ready, every one is consumed, with no
//! signal removed in between. Raising a signal (set, release, post, timer
//! expiry) never invalidates a ready test, so only signal-removing operations
//! take this lock: consuming waits, event reset and pulse completion, timer
//! re-arm and cancel. The lock is a leaf: nothing else is locked or woken
//! while it is held.

use alloc::sync::Arc;
use sync::{NtDispatcher, Spinlock};

use super::NtObject;

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
type Irq = hal_x86_64::X86IrqGate;
#[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
type Irq = hal_aarch64::ArmIrqGate;
#[cfg(not(target_os = "oxide-kernel"))]
type Irq = sync::NoopIrq;

static DISPATCHER: Spinlock<(), NtDispatcher> = Spinlock::new(());

/// Hold the dispatcher lock for one signal-removing step. # C: O(1)
/// # Lk: NtDispatcher (leaf, irqsave)
pub(super) fn lock() -> sync::IrqGuard<'static, (), NtDispatcher, Irq> { DISPATCHER.lock_irqsave::<Irq>() }

/// Acquire every object for thread `tid` at `now_ns`, or none. `pulses[i]`
/// is the pulse epoch the wait captured for an event at index `i`; an
/// unclaimed pulse after it counts as ready and is the signal consumed.
/// Mutants newly owned are indexed after the lock drops, so the owner index
/// is never nested inside it. # C: O(N)
pub fn try_wait_all(objects: &[Arc<NtObject>], tid: u64, now_ns: u64, pulses: &mut [Option<u64>]) -> bool {
    let mut fresh: alloc::vec::Vec<Arc<super::NtMutant>> = alloc::vec::Vec::new();
    {
        let _g = lock();
        for (index, object) in objects.iter().enumerate() {
            let pulsed = object.event().zip(pulses.get(index).copied().flatten())
                .is_some_and(|(event, epoch)| event.pulse_pending_locked(epoch));
            if !pulsed && !object.is_signaled_at(tid, now_ns) { return false; }
        }
        for (index, object) in objects.iter().enumerate() {
            if let (Some(event), Some(Some(epoch))) = (object.event(), pulses.get_mut(index)) {
                if event.try_pulse_since_locked(epoch) { continue; }
            }
            if let Some(mutant) = object.mutant() {
                if mutant.try_acquire_locked(tid) == Some(true) { fresh.push(mutant); }
                continue;
            }
            object.try_wait_at_locked(tid, now_ns);
        }
    }
    for mutant in fresh { mutant.index_acquired(tid); }
    true
}

#[cfg(test)]
#[path = "dispatcher_tests.rs"]
mod tests;
