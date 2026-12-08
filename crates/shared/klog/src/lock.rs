// Console ownership — Linux `console_lock` as printk takes it: a TRYLOCK.
//
// Emitters never wait for the console. A record is stored first (`logbuf.rs`),
// then the emitter tries to become the console owner; if another context owns
// it, that owner prints the new record before it lets go (`flush.rs`
// rechecks after release), so a failed trylock defers the printing rather
// than the emitter. The owner holds the console with local interrupts masked
// (`irq.rs`), so it is never preempted or interrupted on its own CPU while
// owning — the property whose absence wedged a guest when a preempted task
// kept the console and every other CPU spun 40M iterations per line (KI-2078).
//
// Registration paths (boot console, real console handover, ring storage
// install) must exclude printing while they rewire the console set, so they
// take the console with a bounded spin; the owner they wait for is running
// with interrupts masked and only ever prints.

use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

/// Sentinel: lock is free.
const NO_OWNER: u32 = u32::MAX;
/// Sentinel: no cpu-id thunk installed yet (early boot, still UP).
pub(crate) const UNKNOWN_CPU: u32 = u32::MAX - 1;
/// Bounded registration wait, so a dead owner cannot wedge a registration.
const MAX_SPINS: u32 = 40_000_000;

static OWNER: AtomicU32 = AtomicU32::new(NO_OWNER);
static CPU_FN: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Thunk returning the current CPU index, installed once the per-CPU base is
/// live. Same pattern as the clock thunk.
pub type CpuFn = fn() -> u32;

/// Install the cpu-id thunk. Before this, every CPU reports `UNKNOWN_CPU` and
/// the reentrancy shortcut stays off (correct: pre-install we are still UP).
/// # C: O(1)
pub fn set_cpu_fn(f: CpuFn) {
    CPU_FN.store(f as *mut (), Ordering::Release);
}

/// Detach the cpu-id thunk (teardown paths that unwind per-CPU state).
/// # C: O(1)
pub fn clear_cpu_fn() {
    CPU_FN.store(core::ptr::null_mut(), Ordering::Release);
}

/// # C: O(1)
pub(crate) fn cpu_id() -> u32 {
    let raw = CPU_FN.load(Ordering::Acquire);
    if raw.is_null() { return UNKNOWN_CPU; }
    // SAFETY: CPU_FN is only ever populated by set_cpu_fn, which stores a
    // valid CpuFn fn-pointer cast through `as *mut ()`; the reverse transmute
    // restores the identical signature. CpuFn carries no unsafe contract.
    let f: CpuFn = unsafe { core::mem::transmute::<*mut (), CpuFn>(raw) };
    f()
}

/// This CPU's index for per-CPU console state, or `None` while the cpu-id
/// thunk is absent (early boot, still UP — `cont.rs` then keeps its pre-B1474
/// direct path, which is correct with a single emitter).
/// # C: O(1)
pub(crate) fn cpu_index() -> Option<usize> {
    let id = cpu_id();
    if id == UNKNOWN_CPU { return None; }
    Some(id as usize)
}

/// Console-owner token. Dropping it does not release; `release` does, so the
/// owner's release-then-recheck ordering stays explicit at each call site.
pub(crate) struct Owner(bool);

/// Try to become the console owner. Caller has masked local interrupts.
/// # C: O(1)
pub(crate) fn try_acquire() -> Option<Owner> {
    let me = cpu_id();
    OWNER.compare_exchange(NO_OWNER, me, Ordering::SeqCst, Ordering::SeqCst).ok().map(|_| Owner(true))
}

/// Take the console for a registration change, bounded. Caller has masked
/// local interrupts. Returns a non-releasing token after `MAX_SPINS` (a dead
/// owner) or when this CPU already owns it (nested registration from a sink).
/// # C: O(MAX_SPINS) worst case, O(1) uncontended
pub(crate) fn acquire() -> Owner {
    let me = cpu_id();
    if me != UNKNOWN_CPU && OWNER.load(Ordering::Acquire) == me { return Owner(false); }
    let mut spins: u32 = 0;
    loop {
        if let Some(o) = try_acquire() { return o; }
        spins += 1;
        if spins >= MAX_SPINS { return Owner(false); }
        core::hint::spin_loop();
    }
}

/// Release console ownership if `o` took it. SeqCst pairs with the record
/// store's `HEAD` publish (`logbuf::publish`). # C: O(1)
pub(crate) fn release(o: Owner) {
    if o.0 { OWNER.store(NO_OWNER, Ordering::SeqCst); }
}

#[cfg(test)]
impl Owner {
    /// Releasing token for a test that must free a console it took on another
    /// thread before failing. # C: O(1)
    pub(crate) fn stolen_for_test() -> Owner { Owner(true) }
}
