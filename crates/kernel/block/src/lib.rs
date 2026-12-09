// Block layer + page cache per docs/17.
//
// `types.rs` — `BlockOp`, `BlockError`, `PageFlags`, `InodeId`, `PAGE_BYTES`.
// `queue_limits.rs` — canonical block queue topology + sysfs leaf mapping.
// `blockdev.rs` — `BlockDevice` trait + `BlockRequest` + `MemDisk` test backing.
// `zoned.rs` — what a drive says about its zones, the answer that means
// "not a zoned drive", and the sequential-write rule. virtio-blk answers for
// a host-managed drive; every other driver takes the `None` default.
// `completion.rs` — shared BlockIo softirq completion-handler registry.
// `elevator.rs` — I/O-priority dispatch order for requests that had to wait.
// `request_pool.rs` — per-queue request storage completion retires for reuse
// instead of releasing it from the BlockIo softirq.
// `crypto.rs` — inline encryption (Linux blk-crypto): the profile a device
// advertises, the encryption context a request carries, the keyslots a key is
// programmed into, and the software fallback that serves a context no device
// can — so a mount that asked for inline crypto never silently gets plaintext.
// `flags.rs` — the per-request op-flag word: what a submitter says about one
// request beyond its operation, and the predicate a queue reads it through.
// `durability.rs` — the pre-flush / forced-unit-access promise a submitter can
// make about WHEN a write is on the medium, the decision that turns it into
// device commands given what the device advertises, and the one place that
// issues them in order.
// `pagecache.rs` — the file page cache (`17§4`): per-inode radix trees of
// `CachedPage`, the `PG_LOCKED` bit that collapses a racing miss to one fetch,
// the per-inode dirty list and machine-wide dirty thresholds `kflushd` acts
// on, and the two-list LRU reclaim frees clean pages from — never a page
// carrying a write the medium has not got.
// `bdev.rs` — the BLOCK-DEVICE page cache: the address space a raw
// `/dev/<disk>` open reads and writes through, its two-pass writeback, and
// `sync_bdevs` — the device half of `sync(2)`.
//
// The owned-request completion contract is present; individual driver queue
// engines migrate from their synchronous compatibility path to it. Remaining:
// io_uring fixed buffers, and multi-command driver queues.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(any(test, feature = "hosted"))]
extern crate std;

pub mod bdev;
mod bh_gate;
pub mod submit_wait;
pub mod blockdev;
pub mod completion;
pub mod crypto;
pub mod devbridge;
pub mod direct;
pub mod durability;
pub mod elevator;
pub mod flags;
pub mod pagecache;
pub mod pageio;
pub mod partitions;
pub mod queue_limits;
pub mod registry;
pub mod request_pool;
pub mod stats;
pub mod task_io;
pub mod types;
pub mod uapi;
pub mod zoned;

pub use bdev::{sync_bdevs, BdevMapping};
pub use blockdev::{BlockCompletion, BlockDevice, BlockRequest, DaxRegion, MemDisk};
pub use durability::Durability;
pub use flags::RequestFlags;
pub use pagecache::{CachedPage, PageCache};
pub use queue_limits::{QueueFeatures, QueueLimits, LINUX_SECTOR_BYTES, MAX_DISCARD_SECTORS};
pub use request_pool::RequestPool;
pub use registry::{Disk, Partition, ScsiDiskName, register, unregister, by_name, by_index, partition_by_dev, partition_by_label, partition_by_name, partition_by_uuid, partition_by_uuid_offset, rescan_partitions, reserve_scsi_disk_name, snapshot, start_deferred_partition_scans};
pub use zoned::{Zone, ZoneCond, ZoneMgmtOp, ZoneReport, ZoneType};
pub use types::{BlockError, BlockOp, InodeId, KResult, PageFlags, PAGE_BYTES};

#[cfg(target_os = "oxide-kernel")]
use core::sync::atomic::Ordering;

/// Charge a completed block I/O to the current task's cgroup io.stat.
/// The io controller lives in block (Linux: blk-cgroup) — block reads the
/// current task (sched) + charges the cgroup tree directly. Called from the
/// page-cache submit path. No-op on host builds (no live scheduler).
/// # C: O(1) + cgroup lookup
pub fn charge_io(bytes: u64, is_write: bool) {
    #[cfg(target_os = "oxide-kernel")]
    if let Some(t) = sched::live::current() {
        let pid = t.tgid.load(Ordering::Acquire) as u64;
        cgroup::charge_io(pid, bytes, is_write);
    }
    #[cfg(not(target_os = "oxide-kernel"))]
    let _ = (bytes, is_write);
}

#[cfg(test)]
mod tests;

/// Subsystem-level error per `38`. Kept for the existing skeleton
/// `init` shim; the canonical block error is `BlockError` above.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    NotImplemented,
    NoMem,
    Inval,
    Io,
}

#[allow(dead_code)]
pub(crate) type StubResult<T> = core::result::Result<T, Error>;

/// Initialization entry; called by the kernel boot phase per `00§3` /
/// `boot-flow.md`. v1 returns `NotImplemented`; bodies in P1-N.
///
/// # SAFETY: caller is the boot path, runs single-CPU with IRQs off
/// per `boot-flow.md`. Subsystem-specific preconditions documented at
/// the implementation site.
///
/// # C: O(N_pfn) once at boot
/// # Ctx: pre-init, IRQ-off, single-CPU
pub unsafe fn init() -> StubResult<()> {
    Err(Error::NotImplemented)
}

#[cfg(test)]
mod stub_tests {
    use super::*;

    #[test]
    fn init_returns_not_implemented() {
        // SAFETY: hosted-test entry; nothing else has touched the subsystem; init's preconditions trivially hold.
        let r = unsafe { init() };
        assert_eq!(r, Err(Error::NotImplemented));
    }
}

/// Hard-IRQ completion notifications the virtio-blk driver has observed.
/// Paired with `BH_RUNS` this separates "the device stopped notifying us"
/// from "the softirq stopped running" -- indistinguishable from a stalled
/// waiter, and the two have opposite repairs.
pub static IRQ_RAISES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Completion-softirq entries.
pub static BH_RUNS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Used-ring entries the completion softirq has reaped.
pub static BH_REAPED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Ring occupancy published by the driver on every post, for the stall report:
/// requests in flight, requests queued for a free descriptor chain, and free
/// chains. A stall with a non-empty deferred queue and no in-flight request is
/// a dispatch that nothing will restart.
pub static RING_PENDING:  core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Requests waiting for a descriptor chain.
pub static RING_DEFERRED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Descriptor chains available.
pub static RING_FREE:     core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
