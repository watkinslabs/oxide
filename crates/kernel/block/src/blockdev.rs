// `BlockDevice` trait + a `MemDisk` test backing per `17§2`.
//
// `submit` owns a request and completion continuation. Drivers that have not
// yet exposed a hardware queue use its synchronous compatibility default;
// queued drivers override the same canonical entry point and complete later.

extern crate alloc;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use sync::{LockClass, Spinlock};

use crate::queue_limits::QueueLimits;
use crate::types::{BlockError, BlockOp, KResult};

/// A byte-addressable persistent-memory aperture exposed by a block device.
/// The physical range is the device's DAX owner: filesystems may map only
/// bytes inside it, and must add their partition offset before installing a
/// user PTE. Ordinary block devices return `None` from `BlockDevice::dax_region`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaxRegion {
    pub base_pa: u64,
    pub size_bytes: u64,
    pub partition_offset: u64,
    pub synchronous: bool,
}

impl DaxRegion {
    /// Translate a device byte offset into the physical address owned by the
    /// persistent-memory provider. Bounds are checked before addition.
    /// # C: O(1)
    pub fn physical_address(self, byte_off: u64, len: u64) -> Option<u64> {
        let end = byte_off.checked_add(len)?;
        if end > self.size_bytes { return None; }
        self.base_pa.checked_add(self.partition_offset)?.checked_add(byte_off)
    }
}

#[cfg(test)]
mod dax_tests {
    use super::DaxRegion;

    #[test]
    fn physical_address_includes_partition_offset() {
        let region = DaxRegion {
            base_pa: 0x1000_0000,
            size_bytes: 0x4000,
            partition_offset: 0x2000,
            synchronous: false,
        };
        assert_eq!(region.physical_address(0x300, 0x100), Some(0x1000_2300));
        assert_eq!(region.physical_address(0x4000, 1), None);
    }
}

/// In-flight I/O block-list. v1 uses a single Vec for the entire
/// transfer; the spec's `SmallVec<[BufferRef; 4]>` scatter-gather
/// shape lands once io_uring fixed buffers do.
pub struct BlockRequest {
    pub op:           BlockOp,
    pub start_block:  u64,
    pub len_blocks:   u32,
    pub buffer:       Vec<u8>,
    /// I/O priority carried by this request, in the packed `ioprio_set(2)`
    /// encoding. Stamped once at submission from the submitting task's
    /// effective priority when it is still unset, and read by the queue when
    /// it has to choose which of several waiting requests to start next.
    pub ioprio:       i32,
    /// What the submitter said about this request beyond the operation: that
    /// it carries metadata, that it should be boosted ahead of its stream.
    ///
    /// A SEPARATE axis from `ioprio`. That field is the submitting task's
    /// priority class, which the whole task's I/O shares; this word is about
    /// this one request. A submitter that folded a per-request hint into the
    /// class would move every other request the task issues along with it.
    pub flags:        crate::flags::RequestFlags,
    /// What the submitter promised about WHEN this request is on the medium.
    ///
    /// A SEPARATE axis from `flags`, and not for the same reason: every bit of
    /// that word may be dropped without changing which bytes land, while
    /// dropping a bit of this one leaves a write the caller was told was
    /// durable in the device's volatile cache. A request carrying one of these
    /// must be submitted through [`crate::durability::submit::submit_durable`],
    /// which issues the flushes the promise needs and strips what the device
    /// cannot honour — a driver handed the word raw would report completion for
    /// data still in its cache.
    pub durability:   crate::durability::Durability,
    /// This request's completion will be REAPED BY A POLLER, so a driver with
    /// a separate interrupt-free queue must issue it there. Set by the direct
    /// submission path a polled ring drives, and by nothing else: a request
    /// nobody will poll for must stay on a queue whose completions are
    /// signalled, or it never completes at all.
    pub polled:       bool,
    /// The key and starting data unit number this request's payload is
    /// encrypted under, when it is encrypted at all.
    ///
    /// A request carrying one MUST be submitted through
    /// [`crate::crypto::submit_sync`], never handed to a driver directly: a
    /// driver that does not do inline encryption would write the plaintext it
    /// was given and report success, which is indistinguishable downstream
    /// from a device that encrypted.
    pub crypt:        Option<crate::crypto::Ctx>,
    /// This write comes from the block special file's own dirty-page drain,
    /// not a new caller write. Lifecycle owners may admit it while sealing
    /// new writes so pre-existing cache state reaches the medium.
    pub writeback:    bool,
    /// The complete write payload must land or remain unchanged. Only a queue
    /// with nonzero atomic-write limits may receive this semantic; drivers
    /// advertising those limits own the all-or-nothing guarantee.
    pub atomic:       bool,
}

impl Default for BlockRequest {
    /// A zero-length read at block 0 with an unset priority. Exists so a
    /// struct literal naming only the fields it cares about stays valid as
    /// the request grows.
    /// # C: O(1)
    fn default() -> Self {
        Self { op: BlockOp::Read, start_block: 0, len_blocks: 0, buffer: Vec::new(), ioprio: sched::ioprio::DEFAULT,
               flags: crate::flags::RequestFlags::NONE, polled: false, crypt: None, writeback: false,
               durability: crate::durability::Durability::NONE, atomic: false }
    }
}

/// Completion ownership for one submitted request. The request returns to its
/// caller only through this continuation, after device completion has fixed
/// the final read buffer and status.
pub type BlockCompletion = Box<dyn FnOnce(BlockRequest, KResult<()>) + Send>;

impl BlockRequest {
    /// Construct a Read request whose `buffer` length pre-sized to
    /// `len_blocks * block_size` zeros — the device fills it.
    /// # C: O(len_blocks * block_size)
    pub fn new_read(start_block: u64, len_blocks: u32, block_size: u32) -> Self {
        let bytes = (len_blocks as usize) * (block_size as usize);
        Self {
            op: BlockOp::Read,
            start_block, len_blocks,
            buffer: alloc::vec![0u8; bytes],
            ..Default::default()
        }
    }

    /// Construct a Write request whose `buffer` carries the data the
    /// caller wants on disk.
    /// # C: O(1)
    pub fn new_write(start_block: u64, len_blocks: u32, buffer: Vec<u8>) -> Self {
        Self { op: BlockOp::Write, start_block, len_blocks, buffer, ..Default::default() }
    }

    /// The same request with a durability promise on it.
    ///
    /// Additive, and it commits the request to
    /// [`crate::durability::submit::submit_durable`]; see the field.
    /// # C: O(1)
    pub fn with_durability(mut self, d: crate::durability::Durability) -> Self {
        self.durability |= d;
        self
    }

    /// The same request with an encryption context on it.
    ///
    /// Attaching one commits the request to [`crate::crypto::submit_sync`];
    /// see the field.
    /// # C: O(1)
    pub fn with_crypt(mut self, ctx: crate::crypto::Ctx) -> Self {
        self.crypt = Some(ctx);
        self
    }

    /// Mark this as cache writeback after a caller write was admitted. # C: O(1)
    pub fn as_writeback(mut self) -> Self {
        self.writeback = true;
        self
    }

    /// Require torn-write-free completion for the whole request. # C: O(1)
    pub fn as_atomic(mut self) -> Self {
        self.atomic = true;
        self
    }

    /// The same request with `flags` also set on it.
    ///
    /// Additive rather than assigning, so a submitter that adds one hint does
    /// not silently drop one a layer below it already asked for.
    /// # C: O(1)
    pub fn with_flags(mut self, flags: crate::flags::RequestFlags) -> Self {
        self.flags |= flags;
        self
    }

    /// Construct a Linux `WRITE_ZEROES` request. The operation has no data
    /// payload; `no_unmap` forbids a device from implementing zeroing through
    /// deallocation.
    /// # C: O(1)
    pub fn new_write_zeroes(start_block: u64, len_blocks: u32, no_unmap: bool) -> Self {
        Self { op: BlockOp::WriteZeroes { no_unmap }, start_block, len_blocks, buffer: Vec::new(), ..Default::default() }
    }

    /// Construct a Discard request. Discard carries no write payload; the
    /// target releases or zeroes the specified logical block range.
    /// # C: O(1)
    pub fn new_discard(start_block: u64, len_blocks: u32) -> Self {
        Self { op: BlockOp::Discard, start_block, len_blocks, buffer: Vec::new(), ..Default::default() }
    }

    /// Construct a Flush request — empty buffer, transfer length 0.
    /// # C: O(1)
    pub fn new_flush() -> Self {
        Self { op: BlockOp::Flush, start_block: 0, len_blocks: 0, buffer: Vec::new(), ..Default::default() }
    }
}

/// `17§2` trait — what each driver implements.
pub trait BlockDevice: Send + Sync {
    /// Sector size in bytes — 512 or 4096.
    /// # C: O(1)
    fn block_size(&self) -> u32;

    /// Linux bdev_read_only: media writability reported by its provider. # C: O(1)
    fn is_read_only(&self) -> bool { false }

    /// Reject write-class requests at admission, before DMA or cache mutation. # C: O(1)
    fn check_write_access(&self, op: BlockOp) -> KResult<()> {
        if matches!(op, BlockOp::Write | BlockOp::WriteZeroes { .. } | BlockOp::Discard) && self.is_read_only() {
            Err(crate::BlockError::Erofs)
        } else { Ok(()) }
    }

    /// Linux `fs_dax_get_by_bdev`: the device's byte-addressable persistent
    /// memory aperture, if it has one. A block queue without a direct-memory
    /// owner must return `None`; ext4 then refuses `dax=always` instead of
    /// pretending buffered I/O is DAX.
    /// # C: O(1)
    fn dax_region(&self) -> Option<DaxRegion> { None }

    /// Canonical queue topology exposed to userspace. Existing devices which
    /// only know their logical addressing size use a truthful conservative
    /// topology; drivers with real media or virtual-device geometry override
    /// this method with their immutable queue facts.
    /// # C: O(1)
    fn queue_limits(&self) -> KResult<QueueLimits> {
        QueueLimits::for_logical_block_size(self.block_size())
    }

    /// What this device can encrypt in line with a transfer, or `None` when it
    /// does no inline encryption.
    ///
    /// `None` is the honest answer for every driver that has not been taught
    /// to program keys, and it is not a dead end: a request whose context the
    /// device cannot serve is served in software instead. What `None` must
    /// never be read as is permission to submit an encrypted request anyway.
    /// # C: O(1)
    fn crypto_profile(&self) -> Option<&crate::crypto::Profile> { None }

    /// Whether this device advertises a nonzero Linux discard limit.  Callers
    /// may issue `BlockOp::Discard` only when this is true; an unsupported
    /// operation is not a capability probe. # C: O(1)
    fn supports_discard(&self) -> bool { false }

    /// Capacity in `block_size`-sized sectors.
    /// # C: O(1)
    fn capacity_blocks(&self) -> u64;

    /// Submit one owned request. A queued driver returns after posting to its
    /// hardware queue and invokes `completion` from its completion path. The
    /// default preserves correctness for legacy synchronous drivers by
    /// completing inline; callers never need a parallel I/O interface.
    /// # C: depends on driver
    fn submit(&self, mut request: BlockRequest, completion: BlockCompletion) {
        let result = self.submit_sync(&mut request);
        completion(request, result);
    }

    /// Compatibility wait path. New callers submit through [`Self::submit`];
    /// existing drivers retain this required method until their queue engines
    /// move to the canonical owned-request completion path.
    /// # C: depends on driver
    fn submit_sync(&self, req: &mut BlockRequest) -> KResult<()>;

    /// Force pending writes to durable media per `17§2`. Returns once
    /// the device acknowledges.
    /// # C: depends on driver
    fn flush(&self) -> KResult<()>;

    /// Whether this backend has a completion-polling operation at all — Linux
    /// `blk_mq_ops->poll` being installed, not "did a poll just find work".
    ///
    /// Deliberately separate from [`Self::poll_completions`]: a count of zero
    /// means "none finished right now", which is a different answer from "this
    /// backend can never be polled". An admission ladder (io_uring
    /// `IORING_SETUP_IOPOLL`) keys its `EOPNOTSUPP` on THIS predicate; collapsing
    /// the two would refuse a pollable device that happens to be idle and admit
    /// one that can never make progress. # C: O(1)
    fn can_poll(&self) -> bool { false }

    /// Reap completions the device has ALREADY finished, without waiting, and
    /// return how many were delivered (Linux `blk_mq_ops->poll` → the `found`
    /// count `blk_mq_poll` accumulates). Zero means nothing was ready on this
    /// call, never that polling is unsupported — that is [`Self::can_poll`].
    ///
    /// The default reports "found none" rather than an error because a caller
    /// that already passed the capability check must not have to distinguish an
    /// idle device from a refusal on every iteration of its poll loop.
    /// # C: O(completions reaped)
    fn poll_completions(&self) -> usize { 0 }

    /// Notify a swap-capable device that the indicated page-sized backing
    /// extent has no remaining swap PTE references. Most block devices have
    /// no in-memory slot to release, so the default is deliberately inert;
    /// zram overrides it to free its compressed object immediately.
    /// # C: O(1) default
    fn swap_slot_free_notify(&self, _start_block: u64, _len_blocks: u32) -> KResult<()> { Ok(()) }

    /// The drive's zone map, or `None` when it is not a zoned drive.
    ///
    /// The default is `None`, and that answer means exactly one thing: this
    /// device has no zones, so every block on it may be written in any order.
    /// It must never be read as "unknown, assume the usual layout" — a
    /// filesystem that placed blocks on a guessed zone map would write behind
    /// the drive's write pointer, which a host-managed drive refuses and a
    /// host-aware drive silently relocates.
    ///
    /// # C: O(zones)
    fn zone_report(&self) -> Option<crate::zoned::ZoneReport> { None }

    /// Ask the drive to move one zone between states.
    ///
    /// `start_block` names the zone by its FIRST block, which is how the
    /// drive addresses it; a block inside the zone is refused rather than
    /// rounded, because rounding would silently reset a neighbour.
    /// [`crate::zoned::ZoneMgmtOp::ResetAll`] addresses the whole drive and
    /// ignores `start_block`.
    ///
    /// The default refuses: a device with no zones has no zone to manage, and
    /// answering `Ok(())` would tell a caller a transition happened that did
    /// not. # C: one request
    fn zone_mgmt(&self, _op: crate::zoned::ZoneMgmtOp, _start_block: u64) -> KResult<()> {
        Err(BlockError::Eopnotsupp)
    }

    /// Write to a sequential zone WITHOUT naming the block, and learn where
    /// the drive put it.
    ///
    /// This is the operation that makes a sequential zone usable by more than
    /// one writer: an ordinary write has to name the write pointer, which two
    /// writers cannot both do correctly, whereas an append lets the drive
    /// choose and report back. The returned block is where the data landed —
    /// the caller must record THAT, never the pointer it read beforehand.
    ///
    /// `start_block` names the target zone by its first block. The buffer's
    /// length must be a whole number of blocks and within the drive's stated
    /// append limit; a driver splits nothing here, because two appends are
    /// two placements and the caller would only learn one of them.
    /// # C: one request
    fn zone_append(&self, _start_block: u64, _buffer: &[u8]) -> KResult<u64> {
        Err(BlockError::Eopnotsupp)
    }
}

/// In-memory block device for tests + future tmpfs backing. Exposes
/// `Arc<MemDisk>` so multiple consumers can share one backing store.
pub struct MemDisk<C: LockClass> {
    block_size: u32,
    blocks:     Spinlock<Vec<u8>, C>,
}

impl<C: LockClass> MemDisk<C> {
    /// # C: O(capacity_blocks * block_size)
    pub fn new(block_size: u32, capacity_blocks: u64) -> Arc<Self> {
        let bytes = (capacity_blocks as usize) * (block_size as usize);
        Arc::new(Self {
            block_size,
            blocks: Spinlock::new(alloc::vec![0u8; bytes]),
        })
    }
}

impl<C: LockClass> BlockDevice for MemDisk<C> {
    fn block_size(&self) -> u32 { self.block_size }
    fn queue_limits(&self) -> KResult<QueueLimits> {
        QueueLimits::for_logical_block_size(self.block_size)?
            .with_discard(crate::MAX_DISCARD_SECTORS, crate::MAX_DISCARD_SECTORS, self.block_size)
    }
    fn supports_discard(&self) -> bool { true }

    fn capacity_blocks(&self) -> u64 {
        let g = self.blocks.lock();
        (g.len() as u64) / (self.block_size as u64)
    }

    fn submit_sync(&self, req: &mut BlockRequest) -> KResult<()> {
        let bs = self.block_size as usize;
        let off = (req.start_block as usize).checked_mul(bs).ok_or(BlockError::Einval)?;
        let len = (req.len_blocks as usize).checked_mul(bs).ok_or(BlockError::Einval)?;

        match req.op {
            BlockOp::Read => {
                if req.buffer.len() != len { return Err(BlockError::Einval); }
                let g = self.blocks.lock();
                let end = off.checked_add(len).ok_or(BlockError::Einval)?;
                if end > g.len() { return Err(BlockError::Eio); }
                req.buffer.copy_from_slice(&g[off..end]);
                Ok(())
            }
            BlockOp::Write => {
                if req.buffer.len() != len { return Err(BlockError::Einval); }
                let mut g = self.blocks.lock();
                let end = off.checked_add(len).ok_or(BlockError::Einval)?;
                if end > g.len() { return Err(BlockError::Eio); }
                g[off..end].copy_from_slice(&req.buffer);
                Ok(())
            }
            BlockOp::WriteZeroes { .. } => {
                if !req.buffer.is_empty() { return Err(BlockError::Einval); }
                let mut g = self.blocks.lock();
                let end = off.checked_add(len).ok_or(BlockError::Einval)?;
                if end > g.len() { return Err(BlockError::Eio); }
                g[off..end].fill(0);
                Ok(())
            }
            BlockOp::Flush   => Ok(()),
            BlockOp::Discard => {
                let mut g = self.blocks.lock();
                let end = off.checked_add(len).ok_or(BlockError::Einval)?;
                if end > g.len() { return Err(BlockError::Eio); }
                for b in &mut g[off..end] { *b = 0; }
                Ok(())
            }
        }
    }

    fn flush(&self) -> KResult<()> { Ok(()) }
}
