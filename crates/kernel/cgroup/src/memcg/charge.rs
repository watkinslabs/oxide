// Global memcg charge entry points. Each resolves the cgid through the
// lock-free index and acts on the counter owner; none takes the hierarchy
// lock, so they are safe under it, with IRQs off, and from interrupt context.

use super::index::MemcgIndex;
use crate::state::{memory_pressure_hook, MEMCG_INDEX};
use crate::tree::{MemoryCharge, MemoryEvent, MemoryKind, MemoryPressure, MemoryPressureResult};

/// Charge one class against `cgid` in `ix` without running pressure policy:
/// before mount every charge is admitted; an unknown or offline cgid is
/// refused. # C: O(depth)
pub fn charge_in(ix: &MemcgIndex, cgid: u64, kind: MemoryKind, bytes: u64) -> MemoryCharge {
    if !ix.is_mounted() { return MemoryCharge::Charged { crossed_high: false }; }
    ix.with(cgid, |m| m.try_charge(kind, bytes)).unwrap_or(MemoryCharge::Offline)
}

/// Try to charge resident bytes to an allocating memcg. Page allocation and
/// COW paths store this `cgid` in PageMeta and use it again on final release.
/// # C: O(depth)
pub fn try_charge_memcg(cgid: u64, bytes: u64) -> bool {
    try_charge_memory(cgid, MemoryKind::Anon, bytes)
}

/// Charge a concrete resident-memory class from a context that may reclaim.
/// The caller must retain both `cgid` and `kind` until its matching release.
/// High crossings and limit failures run the pressure owner afterwards.
/// # C: O(depth) + pressure policy
/// # Sleeps: via the pressure hook
pub fn try_charge_memory(cgid: u64, kind: MemoryKind, bytes: u64) -> bool {
    loop {
        match charge_in(&MEMCG_INDEX, cgid, kind, bytes) {
            MemoryCharge::Charged { crossed_high } => {
                if crossed_high {
                    if let Some(hook) = memory_pressure_hook() { let _ = hook(cgid, MemoryPressure::High); }
                }
                return true;
            }
            MemoryCharge::Max { limit_cgid } => {
                let retry = memory_pressure_hook()
                    .map(|hook| hook(cgid, MemoryPressure::Max { limit_cgid }) == MemoryPressureResult::Retry)
                    .unwrap_or(false);
                if !retry { return false; }
            }
            MemoryCharge::Offline => return false,
        }
    }
}

/// Charge from a context that cannot reclaim or fail (IRQs off, heap growth,
/// interrupt): no pressure policy runs; at a hard limit the charge is forced
/// over the limit after the `max` event, as an atomic allocation is.
/// # C: O(depth) # Ctx: any; lock-free
pub fn try_charge_memory_atomic(cgid: u64, kind: MemoryKind, bytes: u64) -> bool {
    charge_atomic_in(&MEMCG_INDEX, cgid, kind, bytes)
}

/// `try_charge_memory_atomic` against an explicit index. # C: O(depth)
pub fn charge_atomic_in(ix: &MemcgIndex, cgid: u64, kind: MemoryKind, bytes: u64) -> bool {
    match charge_in(ix, cgid, kind, bytes) {
        MemoryCharge::Charged { .. } => true,
        MemoryCharge::Max { .. } => ix.with(cgid, |m| m.force_charge(kind, bytes)).is_some(),
        MemoryCharge::Offline => false,
    }
}

/// Uncharge resident bytes from the cgid stored in the released PageMeta.
/// # C: O(depth) # Ctx: any
pub fn uncharge_memcg(cgid: u64, bytes: u64) { uncharge_memory(cgid, MemoryKind::Anon, bytes); }

/// Release a concrete resident-memory class from its canonical owner.
/// # C: O(depth) # Ctx: any
pub fn uncharge_memory(cgid: u64, kind: MemoryKind, bytes: u64) {
    let _ = MEMCG_INDEX.with(cgid, |m| m.uncharge(kind, bytes));
}

/// Record an event at the lifecycle owner that observed it.  This never
/// guesses reclaim or OOM outcomes; those owners call it only after truth.
/// # C: O(chain) # Ctx: any
pub fn record_memory_event(cgid: u64, event: MemoryEvent) {
    let _ = MEMCG_INDEX.with(cgid, |m| m.record(event));
}

/// Reserve a canonical swap slot against its allocating memcg's
/// `memory.swap.max`. A slot owns the charge until its final PTE reference is
/// removed, independent of later task migration. # C: O(depth)
pub fn try_charge_swap(cgid: u64, bytes: u64) -> bool { charge_swap_in(&MEMCG_INDEX, cgid, bytes) }

/// `try_charge_swap` against an explicit index: admitted before mount,
/// refused for an unknown or offline cgid. # C: O(depth)
pub fn charge_swap_in(ix: &MemcgIndex, cgid: u64, bytes: u64) -> bool {
    if !ix.is_mounted() { return true; }
    ix.with(cgid, |m| m.try_charge_swap(bytes)).unwrap_or(false)
}

/// Release a canonical swap-slot charge after final slot destruction.
/// # C: O(depth) # Ctx: any
pub fn uncharge_swap(cgid: u64, bytes: u64) {
    let _ = MEMCG_INDEX.with(cgid, |m| m.uncharge_swap(bytes));
}
