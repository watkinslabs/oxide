//! One namespace accounting transaction for reserve, commit, abort and detach.
use core::sync::atomic::{AtomicU64, Ordering};
use sync::MountTable;
use crate::{irq_lock::IrqLock, KResult, VfsError};
use super::MntNamespace;

/// Default per-namespace mount ceiling. # C: O(1)
pub const DEFAULT_MOUNT_MAX: u64 = 100_000;
static SYSCTL_MOUNT_MAX: AtomicU64 = AtomicU64::new(DEFAULT_MOUNT_MAX);

/// Current mount ceiling; lowering it does not revoke existing slots. # C: O(1)
pub fn sysctl_mount_max() -> u64 { SYSCTL_MOUNT_MAX.load(Ordering::Acquire) }

/// Set the mount ceiling consumed by future reservations. # C: O(1)
pub fn set_sysctl_mount_max(value: u64) { SYSCTL_MOUNT_MAX.store(value, Ordering::Release); }

struct Counts { live: u64, pending: u64 }

// Leaf under MOUNT_WRITE or caller locks: arithmetic only, no callbacks,
// allocation, registry access, owner release, or acquisition of another lock.
// IRQ-save matches final-put callers; no reservation guard retains this lock.
pub(super) struct MountCounts(IrqLock<Counts, MountTable>);

impl MountCounts {
    /// # C: O(1)
    pub(super) const fn new() -> Self { Self(IrqLock::new(Counts { live: 0, pending: 0 })) }

    /// # C: O(1); # Lk: accounting leaf; # Ctx: any; # Sleeps: no
    pub(super) fn reserve(&self, num: u64) -> KResult<()> {
        self.0.with(|counts| {
            if num == 0 { return Ok(()); }
            let available = sysctl_mount_max().checked_sub(counts.live)
                .and_then(|remaining| remaining.checked_sub(counts.pending));
            if available.is_none_or(|remaining| num > remaining) { return Err(VfsError::Enospc); }
            counts.pending += num;
            Ok(())
        })
    }

    /// # C: O(1); # Lk: accounting leaf; # Ctx: any; # Sleeps: no
    pub(super) fn commit(&self, num: u64) {
        self.0.with(|counts| {
            hal::kassert!(counts.pending >= num, "mount commit exceeds reservation");
            counts.pending -= num;
            counts.live += num;
        });
    }

    /// # C: O(1); # Lk: accounting leaf; # Ctx: any; # Sleeps: no
    pub(super) fn abort(&self, num: u64) {
        self.0.with(|counts| {
            hal::kassert!(counts.pending >= num, "mount abort exceeds reservation");
            counts.pending -= num;
        });
    }

    /// # C: O(1); # Lk: accounting leaf; # Ctx: any; # Sleeps: no
    pub(super) fn detach(&self, num: u64) {
        self.0.with(|counts| {
            hal::kassert!(counts.live >= num, "mount detach exceeds live count");
            counts.live -= num;
        });
    }
}

impl MntNamespace {
    /// Coherent live and admitted-pending counts from this namespace owner.
    /// # C: O(1); # Lk: accounting leaf; # Ctx: any; # Sleeps: no
    pub fn mount_counts(&self) -> (u64, u64) {
        self.counts.0.with(|counts| (counts.live, counts.pending))
    }

    /// Release successfully unlinked mounts, with the namespace retained by caller.
    /// # C: O(1); # Lk: accounting leaf; # Ctx: any; # Sleeps: no
    pub fn detach_mounts(&self, num: u64) { self.counts.detach(num); }

    /// Publish the first anonymous root independently of graft admission.
    /// Caller owns MOUNT_WRITE and has not published another mount. # C: O(1)
    pub(crate) fn initialize_root_mount(&self) {
        self.counts.0.with(|counts| {
            hal::kassert!(counts.live == 0 && counts.pending == 0, "mount root initialized twice");
            counts.live = 1;
        });
    }
}
