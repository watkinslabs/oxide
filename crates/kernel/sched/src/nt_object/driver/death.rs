//! Death notice of an object a driver host maps (`31gi§6`). The object's
//! final release schedules the reclaim worker, which queues every manager's
//! FREE IRPs for dead unowned entries and sets that manager's sync, so an
//! idle host learns of the death without pumping for another reason.
//!
//! Ctx: a final release runs in its caller's context (arbitrary held locks,
//! IRQ or BH state), so `Drop` only publishes a preallocated work item; the
//! map sweep, IRP allocation and sync signal run on the worker in process
//! context with no lock held (the delayed final put shape).
//!
//! Module manifest: `worker` the reclaim work item (`inert` without a
//! running scheduler).

use alloc::{sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use sync::{NtDeviceManagers, Spinlock};
use super::manager::NtDeviceManager;

/// Carried by every mappable identity (NT object, task, thread group);
/// armed once a manager maps it.
pub struct KernelObjectDeath(AtomicBool);

impl KernelObjectDeath {
    /// Unmapped notice. # C: O(1)
    pub const fn new() -> Self { Self(AtomicBool::new(false)) }
    /// A manager mapped the carrier: its death must reach the managers.
    /// # C: O(1)
    pub fn note_mapped(&self) { self.0.store(true, Ordering::Release); }
}

impl Default for KernelObjectDeath { fn default() -> Self { Self::new() } }

impl Drop for KernelObjectDeath {
    fn drop(&mut self) {
        if !self.0.load(Ordering::Acquire) { return; }
        DEATHS.fetch_add(1, Ordering::Relaxed);
        worker::schedule();
    }
}

#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
#[path = "death/worker.rs"]
mod worker;
#[cfg(not(any(target_os = "oxide-kernel", test, feature = "hosted")))]
#[path = "death/inert.rs"]
mod worker;

/// Mapped carriers that died; observable by tests of the hook.
static DEATHS: AtomicU64 = AtomicU64::new(0);
static MANAGERS: Spinlock<Vec<Weak<NtDeviceManager>>, NtDeviceManagers> = Spinlock::new(Vec::new());

/// Mapped carriers that have died so far. # C: O(1)
pub fn mapped_deaths() -> u64 { DEATHS.load(Ordering::Relaxed) }

/// Record a new manager for the reclaim worker. # C: O(N_managers)
pub(super) fn register(manager: &Arc<NtDeviceManager>) {
    let mut list = MANAGERS.lock();
    list.retain(|weak| weak.strong_count() != 0);
    list.push(Arc::downgrade(manager));
}

/// The reclaim worker's body: every live manager queues one FREE per dead
/// unowned entry and sets its sync. # C: O(Σ N_map)
/// # Ctx: process, no lock held
pub fn reap_dead_kernel_objects() {
    let managers: Vec<Arc<NtDeviceManager>> = MANAGERS.lock().iter().filter_map(Weak::upgrade).collect();
    for manager in managers { manager.reclaim(); }
}
