// Synchronization primitives per docs/06§3 + `06§4`. Crate-level home
// for Spinlock, LockClass, IrqGate, PerCpu, and intrusive TaskWorkLink.
// RwLock + SeqLock + RCU
// land alongside their first consumers in the dep order from
// `boot-flow.md`.

#![no_std]

extern crate alloc;

#[cfg(any(test, feature = "hosted"))]
extern crate std;

#[cfg(feature = "debug-lockdep")]
pub mod lockdep;
pub mod lock_order;
mod percpu;
mod lock_class;
/// The preempt-count gate every spinning lock here takes, so a lock owner
/// cannot be descheduled inside its critical section (Linux `spin_lock` =
/// `preempt_disable` + acquire).
pub mod preempt_gate;
pub use preempt_gate::{set_preempt_ops, PreemptOps};
pub use lock_class::*;
/// The single relax step every spin loop here takes — and the hook that lets a
/// spinning CPU keep servicing cross-CPU work it owes.
pub mod spin_relax;
pub use spin_relax::{relax, set_spin_relax_hook, SpinRelaxFn};
/// `spin_lock_bh` gate for crates below `sched`, forwarding to its installed pair.
mod bh_hook;
pub use bh_hook::{install_bh_hooks, BhHooks, InstalledBh};
mod rcu;
mod rwlock;
mod irq_spinlock;
pub use irq_spinlock::IrqSpinlock;
mod seqlock;
/// Sleeping-rwsem owner word the hung-task report reads (Linux `sem->owner`).
pub mod rwsem_owner;
pub use rwsem_owner::RwsemOwner;
mod task_work;
/// Serialisation for the tests that install or read the process-global
/// preempt gate; see `test_serial::gate`.
#[cfg(test)]
mod test_serial;
#[cfg(test)]
mod tests;
pub use percpu::{
    CacheLine, CpuLocalSource, NoopCpuLocal, PerCpu, CACHELINE_BYTES, MAX_CPUS,
};
pub use seqlock::SeqLock;
pub use task_work::TaskWorkLink;
pub use rcu::{
    batch as rcu_batch, call_rcu, cpu_qs, gp_probe, invoke_probe, invoked_callbacks, note_qs, pending_callbacks, GpProbe, GpState,
    queue_rcu_work, rcu_barrier, rcu_core, rcu_pending, set_core_hooks, set_cpu_hooks,
    rcu_read_lock, set_wait_hooks, synchronize_rcu, wait_epoch, RcuCallback, RcuReadGuard,
};
pub use rwlock::{RwLock, RwReadGuard, RwWriteGuard};

#[cfg(any(test, feature = "hosted"))]
pub use percpu::HostedCpuLocal;

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "debug-smp")]
use core::sync::atomic::AtomicU64;

// ---------------------------------------------------------------------------
// IrqGate — generic gate that enables `lock_irqsave` per `06§3.1`
// without a `dyn` trait. Hosted tests use `NoopIrq`; arch crates supply
// their own gate via HAL `CpuOps` (`14§4`). Generic-only per `07§5`.
// ---------------------------------------------------------------------------

pub trait IrqGate: 'static {
    /// Save current IRQ state, disable IRQs, return opaque flags.
    /// # SAFETY: hardware-state mutation; caller must pair with `restore`.
    /// # C: O(1)
    unsafe fn save_disable() -> u64;
    /// Save current IRQ state, ENABLE IRQs, return opaque flags. Inverse of
    /// `save_disable`: pairs with `restore` to run a bounded section with IRQs
    /// ON inside an IRQ-masked entry, exit, or idle context. Caller must
    /// hold no plain lock that IRQ/softirq context also takes (else deadlock).
    /// # SAFETY: hardware-state mutation; caller must pair with `restore`.
    /// # C: O(1)
    unsafe fn save_enable() -> u64;
    /// Restore IRQ state from `flags`.
    /// # SAFETY: caller pairs this with the matching `save_disable`.
    /// # C: O(1)
    unsafe fn restore(flags: u64);
}

/// Hosted/no-op gate — used in tests and any context with no hardware
/// IRQs to disable. Real arch gates live in `hal-x86_64` / `hal-aarch64`.
pub struct NoopIrq;
impl IrqGate for NoopIrq {
    unsafe fn save_disable() -> u64 { 0 }
    unsafe fn save_enable() -> u64 { 0 }
    unsafe fn restore(_flags: u64) {}
}

// ---------------------------------------------------------------------------
// BhGate — the softirq counterpart of `IrqGate`, enabling `lock_bh`
// (Linux `spin_lock_bh`) per `06§3.1`.
//
// Same shape and the same reason as `IrqGate`: the bottom-half count lives in
// `sched`'s `preempt_count`, which is ABOVE `sync` in the dep order, so `sync`
// cannot call it directly. The gate is a generic parameter the caller supplies,
// monomorphized per `07§5` — no `dyn`.
//
// `spin_lock_bh` is the correct fix for a lock shared between process context
// and a SOFTIRQ (not a hard IRQ): disabling bottom halves on this CPU is
// sufficient and far cheaper than masking interrupts. `lock_irqsave` remains
// the fix when the sharer is a hard-IRQ handler.
// ---------------------------------------------------------------------------

pub trait BhGate: 'static {
    /// Enter `spin_lock_bh` accounting: raise this CPU's BH-disable field and
    /// its spinning-lock preemption credit.
    /// # SAFETY: must pair 1:1 with `enable`; an unbalanced disable pins
    /// `in_interrupt()` true on this CPU and stops it rescheduling.
    /// # C: O(1)
    unsafe fn disable();
    /// Diagnose the pair while the acquisition trace is still live.
    /// Production gates normally use this no-op default. # C: O(1)
    fn check_enable() {}
    /// Identify the acquisition if the BH-disable credit was lost. # C: O(1)
    fn check_enable_at(_rank: u16, _site: &'static core::panic::Location<'static>) { Self::check_enable(); }
    /// Leave `spin_lock_bh` accounting and drain anything that became pending
    /// while bottom halves were off.
    /// # SAFETY: must pair a prior `disable`, at a point where a softirq drain
    /// and a reschedule are legal (lock already released).
    /// # C: O(1) + drain
    unsafe fn enable();
}

/// Hosted/no-op gate — no softirq machinery to gate. Real gate lives in
/// `sched` (`SchedBh`), which owns `preempt_count`.
pub struct NoopBh;
impl BhGate for NoopBh {
    unsafe fn disable() {}
    unsafe fn enable() {}
}

mod spin;
pub use spin::*;
