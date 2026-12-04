// Mount ownership split for the ext4 mount layer.
//
// Module manifest:
// - core: mount open path, cached state, metadata shadowing, and GDT access.
// - csum_trace: one-shot debug origin record for a rejected metadata checksum.
// - blocks: inode reads, extent walks, file-block I/O, and inode flag helpers.
// - indirect: legacy direct/indirect block mapping for read-side consumers.
// - inline: Linux inline-data reads, directory mutation, and regular-file
//   mutation/conversion; all inline consumers share this layout owner.
// - dirs: directory mutation, directory lookup, and absolute path walk.
// - errors: the volume's error history — recording an event, reading it back.
// - io: raw byte-range block-device helpers shared by sibling modules.
// - lifecycle: superblock state/mount-count/time writeback (mount = dirty,
//   unmount = clean), the Linux ext4_setup_super / ext4_put_super half.
// - log_control: per-mount filesystem-error emission policy.
// - mmp: the per-superblock multiple-mount protection owner and disk record.
// - quota: VFS quota backref and exact i_blocks delta charging.
// - controls: live owners behind mount controls and diagnostics.
// - sb_update: periodic lifetime-write accounting and superblock persistence.
// - validity: Linux system-block ownership and block-validity checks.
// - debug: diagnostics selected by the filesystem's `debug` mount policy.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use ::core::sync::atomic::{AtomicBool, Ordering};

use block::BlockDevice;
use sync::{Guard, Spinlock, Superblock as SuperblockLockClass};

use crate::dir;
use crate::gdt::{GdtError, GroupDesc};
use crate::inode::InodeError;
use crate::superblock::{Superblock, SuperblockError};

mod blocks;
mod batch;
mod commit_owner;
mod controls;
pub(crate) use commit_owner::JournalCommit;
mod core;
pub(crate) use core::{ctx_id, gdt_block_byte_offset_for};
mod csum_trace;
mod debug;
/// Register the current-context id source for the transaction gate (kernel).
#[cfg(target_os = "oxide-kernel")]
pub use core::set_ctx_id_hook;
pub(crate) use csum_trace::first_csum_failure;
mod dirs;
pub(crate) use dirs::{DirReplacement, PreparedDirEdits, PreparedDirInsert};
pub(crate) use dirs::publication as namespace_publication;
mod direct;
pub(crate) mod errors;
pub(crate) use errors::{ErrorPhase, ErrorDisposition};
#[cfg(not(target_os = "oxide-kernel"))]
mod faults;
mod geometry;
mod io;
mod indirect;
pub(crate) mod inline;
mod lifecycle;
mod ioctl;
mod log_control;
pub(crate) use lifecycle::OrphanRecoveryScope;
mod mmp;
mod ownership;
mod quota;
mod resize;
pub(crate) mod sb_update;
mod tune;
pub(crate) use tune::TuneState;
pub(crate) mod validity;
#[cfg(test)]
mod external_journal_tests;

pub(crate) use io::{read_byte_range_pub, write_durable_block};
pub(crate) use io::write_byte_range as io_write_byte_range;

/// Errors at the Mount layer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MountError {
    ReadOnly,
    BlockIo,
    JournalAborted,
    ForcedShutdown,
    Fscrypt(fscrypt::FscryptError),
    Superblock(SuperblockError),
    Gdt(GdtError),
    Inode(InodeError),
    Dir(dir::DirError),
    /// Path component not found.
    NotFound,
    /// Path component was not a directory.
    NotDir,
    /// An extent-only operation was requested for a legacy or inline inode.
    NotExtents,
    /// File extent tree depth > 0; v1 supports only inline extents.
    DepthUnsupported,
    /// No free block/inode found in any group.
    NoSpace,
    /// Caller passed a physical block outside any group.
    BadBlock,
    /// Caller asked to free a block whose bit was already clear.
    DoubleFree,
    /// Inline extent table is full and growth into an external
    /// node is not yet supported (v1 cap = 4 inline leaves).
    ExtentTreeFull,
    /// Directory block has no free slot for a new entry and
    /// dir-block growth is not yet wired (P7b-03 minimum).
    DirFull,
    /// Extent tree is malformed: root depth exceeds `EXT4_MAX_EXTENT_DEPTH`, or
    /// an interior node's depth did not strictly decrease toward its child (a
    /// cyclic / corrupt tree). Rejected instead of descended so a bad image
    /// cannot spin the walk forever. Linux `__ext4_ext_check`.
    CorruptExtentTree,
    /// metadata_csum verification failed on a read: the stored crc32c of a
    /// superblock / group descriptor / bitmap / inode / directory block /
    /// extent node does not match a recompute (Linux `EFSBADCRC`). The bytes
    /// are refused instead of silently accepted as valid. Surfaces as EIO.
    BadChecksum,
    /// The superblock advertises an INCOMPAT feature we don't implement, or a
    /// RO_COMPAT feature we can't safely write (and we have no RO-mount path):
    /// mounting would misinterpret the layout (bigalloc cluster bitmap, meta_bg,
    /// inline_data, encrypt, …). Refused at `Mount::open` (Linux
    /// `EXT4_FEATURE_*_SUPP` check). Surfaces as EINVAL.
    UnsupportedFeature,
    /// Another writer or filesystem checker owns the MMP record.
    MultipleMount,
    /// Another context owns online resize admission.
    ResizeBusy,
    /// MMP admission was interrupted before ownership was established.
    MountInterrupted,
    /// The MMP record magic is malformed.
    MmpBadMagic,
    /// The MMP record checksum is malformed.
    MmpBadChecksum,
    /// The MMP block lies outside filesystem data blocks.
    MmpInvalidBlock,
    /// A required per-superblock worker could not be created.
    NoMemory,
    /// VFS quota layer rejected or failed accounting.
    Quota(vfs::VfsError),
}

/// Background writer and put_super ownership, serialized across remount.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WritebackState { Writable, ReadOnly, Closed }

/// One persistent owner for a filesystem metadata block.  The clean bytes
/// live in its MetadataEntry; this object is the synchronization identity, just
/// as Linux keeps lock/completion and JBD2 membership on the buffer head
/// rather than creating separate read and write owners.
pub(crate) struct MetadataBuffer {
    pub(crate) write_owner: ::core::sync::atomic::AtomicU64,
    pub(crate) write_depth: ::core::sync::atomic::AtomicU32,
    pub(crate) write_wait: sched::live::WaitList,
}

/// One read request. Waiters retain their exact result across invalidation or retry.
pub(crate) struct MetadataRead {
    pub(crate) done: AtomicBool,
    pub(crate) result: Spinlock<Option<(u64, Result<Arc<Vec<u8>>, MountError>)>, SuperblockLockClass>,
    pub(crate) wait: sched::live::WaitList,
}

/// The mount lock owns the in-flight read pointer for this persistent buffer.
/// Completion takes its own lock only after releasing the mount lock.
pub(crate) struct MetadataEntry {
    buffer: Arc<MetadataBuffer>,
    read: Option<Arc<MetadataRead>>,
    current: Option<Arc<Vec<u8>>>,
    checkpoint_refs: usize,
    clean_ticket: Option<u64>,
}
impl Default for MetadataEntry {
    fn default() -> Self { Self { buffer: Arc::new(MetadataBuffer::new()), read: None, current: None, checkpoint_refs: 0, clean_ticket: None } }
}
impl MetadataEntry {
    fn start_read(&mut self) -> (Arc<MetadataRead>, bool) {
        if let Some(pending) = &self.read { return (pending.clone(), false); }
        let read = Arc::new(MetadataRead::new());
        self.read = Some(read.clone());
        (read, true)
    }
}

pub use core::JournalCredits;
pub(crate) use core::{JournalHandles, JournalScope, JournalReservation, budgets};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalForget { Forget, Revoke }
pub(crate) use core::RunningForgets;

impl MetadataBuffer {
    pub(crate) fn new() -> Self {
        Self { write_owner: ::core::sync::atomic::AtomicU64::new(0),
               write_depth: ::core::sync::atomic::AtomicU32::new(0),
               write_wait: sched::live::WaitList::new() }
    }

}

impl MetadataRead {
    fn new() -> Self {
        Self { done: AtomicBool::new(false), result: Spinlock::new(None), wait: sched::live::WaitList::new() }
    }
    pub(crate) fn complete(&self, epoch: u64, result: Result<Arc<Vec<u8>>, MountError>) {
        let mut slot = self.result.lock();
        // Completion is a one-shot ownership transfer. A broken lower layer
        // must not overwrite the result a waiter has already been promised.
        if slot.is_some() { return; }
        *slot = Some((epoch, result));
        drop(slot);
        self.done.store(true, Ordering::Release);
        self.wait.wake_all();
    }
}

impl From<SuperblockError> for MountError { fn from(e: SuperblockError) -> Self { MountError::Superblock(e) } }
impl From<GdtError>        for MountError { fn from(e: GdtError)        -> Self { MountError::Gdt(e) } }
impl From<InodeError>      for MountError { fn from(e: InodeError)      -> Self { MountError::Inode(e) } }
impl From<dir::DirError>   for MountError { fn from(e: dir::DirError)   -> Self { MountError::Dir(e) } }

/// Mutable cached state — locked under `state` for any RW path.
pub struct MountState {
    /// Length of the on-disk GDT image. Descriptor bytes themselves belong to
    /// the canonical metadata-buffer cache, never to mount state.
    pub(crate) gdt_len: usize,
    /// Running transaction membership only. Current readable bytes belong to
    /// MetadataEntry; frozen committed versions belong to checkpoint records.
    pub(crate) running_buffers: Option<alloc::collections::BTreeSet<u64>>,
    /// Completed ordered data and physical initialization must be stable
    /// before the running transaction can make their mappings replayable.
    pub(crate) data_flush_pending: bool,
    pub(crate) running_forgets: RunningForgets,
    /// Committed transactions retained until their filesystem home blocks are
    /// checkpointed in order. The journal superblock remains dirty while this
    /// list is non-empty, so recovery owns the same bytes if power is lost.
    pub(crate) pending_checkpoints: Vec<crate::journal::PendingCheckpoint>,
    /// Next free journal slot and number of occupied slots after the oldest
    /// uncheckpointed transaction. This is the in-memory equivalent of JBD2's
    /// running log head; it prevents a second commit from overwriting a list
    /// entry before the checkpoint owner advances the on-disk tail.
    pub(crate) journal_cursor: Option<crate::jbd2::LogCursor>,
    pub(crate) journal_used: u32,
    /// Clean-image reclaim index only; current bytes belong to MetadataEntry.
    pub(crate) metadata_order: alloc::collections::BTreeSet<(u64, u64)>,
    pub(crate) metadata_ticket: u64,
    /// Monotonic invalidation generation for clean metadata bytes. An
    /// in-flight read may only publish into the generation it started in.
    pub(crate) metadata_epoch: u64,
    /// One persistent buffer identity per metadata LBA. Read completion and
    /// journal write ownership both use this object, matching Linux's
    /// buffer_head/JBD2 ownership boundary.
    pub(crate) metadata_buffers: alloc::collections::BTreeMap<u64, MetadataEntry>,
    /// Inode-table windows already queued for asynchronous warming. The
    /// metadata cache remains the byte owner; this set only suppresses
    /// duplicate work items until their owner completes.
    pub(crate) metadata_prefetches: alloc::collections::BTreeSet<u64>,
    /// Largest free buddy order known for each group. A missing entry means
    /// that group has not yet had its bitmap scanned by this mount.
    pub(crate) group_free_order: alloc::collections::BTreeMap<u32, u8>,
    /// Linux's largest-free-order xarrays, represented by order-indexed sets.
    pub(crate) group_free_order_index: alloc::collections::BTreeMap<u8, alloc::collections::BTreeSet<u32>>,
    /// Average free-fragment order known for each loaded group. Linux uses
    /// this second index to avoid probing groups whose average fragment is
    /// smaller than a multiblock request.
    pub(crate) group_avg_fragment_order: alloc::collections::BTreeMap<u32, u8>,
    /// Linux's average-fragment xarrays, represented by order-indexed sets.
    pub(crate) group_avg_fragment_index: alloc::collections::BTreeMap<u8, alloc::collections::BTreeSet<u32>>,
    /// Groups whose complete free-space bitmap was successfully discarded.
    /// A newly freed cluster clears membership before a later FITRIM scan.
    pub(crate) trimmed_groups: alloc::collections::BTreeSet<u32>,
    /// Reusable locality-group data preallocation tails. Their allocation bits
    /// are durable; this index owns transfer to an extent or explicit reclaim.
    pub(crate) group_prealloc: alloc::collections::BTreeMap<(usize, u32, u8), Vec<crate::balloc::prealloc::GroupPrealloc>>,
    /// Last successful stream-allocation group, keyed by the Linux-style
    /// inode hash slot. The allocator uses this as the next stream goal.
    pub(crate) stream_last_groups: alloc::collections::BTreeMap<u32, u32>,
    /// Per-inode preallocation identities own allocated tails. Retained leases
    /// stabilize an in-flight selection until ownership transfers to an extent.
    pub(crate) inode_prealloc: alloc::collections::BTreeMap<u32, Vec<Arc<crate::balloc::prealloc::InodePrealloc>>>,
    /// Xattr cache entries own share-candidate lifetimes, never block bytes.
    pub(crate) xattr_block_cache: alloc::collections::BTreeMap<u32, Vec<Arc<crate::xattr::cache::CacheEntry>>>,
    /// EA cache entries own value-candidate lifetimes, never inode bytes.
    pub(crate) ea_inode_cache: alloc::collections::BTreeMap<u32, Vec<Arc<crate::xattr::cache::CacheEntry>>>,
    /// Cross-operation batching (Linux jbd2 running-transaction model). When
    /// set, the `running_buffers` PERSISTS across `run_journaled` scopes: each op joins
    /// the running transaction instead of committing its own, and the batch is
    /// drained by `commit_batch` on a trigger (size threshold / fsync / sync /
    /// unmount). Committing per-op (the default) makes every fs-heavy service
    /// pay a full journal commit and checkpoint per operation — the systematic
    /// sysinit slowness. Opt-in per mount (rootfs enables it).
    pub(crate) batch: bool,
    /// Freed bitmap ranges remain unavailable until this transaction commits.
    /// The bitmap owns allocation; these intervals own pre-commit reuse exclusion.
    pub(crate) pending_frees: crate::range_set::Intervals,
    /// Active journal handles in immediate and batch modes, keyed by execution context.
    /// Each context retains one nested handle; the running transaction owns
    /// all published metadata regardless of an individual operation result.
    pub(crate) handles: JournalHandles,
    /// Close new top-level handles while the commit owner drains admitted updates.
    pub(crate) sealing_handles: bool,
    pub(crate) next_generation: u64,
    pub(crate) running_generation: u64,
    pub(crate) committed_generation: u64,
    pub(crate) barrier_generation: u64,
    pub(crate) inode_generations: alloc::collections::BTreeMap<u32, (u64, u64)>,
}

pub type MountStateGuard<'a> = Guard<'a, MountState, SuperblockLockClass>;

/// One canonical journal-storage owner for this mount. Internal journals map
/// through the filesystem inode; external journals retain the registry claim
/// that prevents their disk or partition from disappearing under JBD2.
pub(crate) enum JournalBacking {
    None,
    Internal,
    External { claim: block::registry::DeviceClaim, start: u64, len: u64 },
}

impl JournalBacking {
    /// # C: O(1)
    pub(crate) fn device(&self, fs: &Arc<dyn BlockDevice>) -> Option<Arc<dyn BlockDevice>> {
        match self {
            Self::None => None,
            Self::Internal => Some(fs.clone()),
            Self::External { claim, .. } => Some(claim.device()),
        }
    }
}

/// Mounted ext4 filesystem.
pub struct Mount {
    pub(crate) dev: Arc<dyn BlockDevice>,
    pub(crate) journal_backing: JournalBacking,
    /// The mounted superblock copy selected by `sb=`, in device bytes.
    superblock_offset: u64,
    /// Weak self-reference used only to hand deferred metadata work a
    /// lifetime-owned mount without creating a reference cycle. It is
    /// installed when the VFS-facing `RootfsState` takes ownership of the
    /// freshly opened mount; standalone hosted Mount users remain synchronous.
    pub(crate) self_ref: Spinlock<Weak<Mount>, SuperblockLockClass>,
    /// Mount-time geometry/format snapshot; live mutable fields are owned by
    /// canonical superblock metadata, including feature advertisement/counters.
    pub sb: Superblock,
    /// Canonical live values for fields that online tuning may change.
    pub(crate) tune: TuneState,
    /// Last known valid filesystem wall time, used only until the VFS clock
    /// provider is seeded. One mount-wide fallback feeds every timestamp.
    pub(crate) wall_time_floor: u32,
    /// First-mount negotiated geometry/record format, without cached journal bytes.
    /// Recovery retains its input format; ordinary emission uses this owner.
    pub(crate) journal_format: Option<crate::journal::JournalFormat>,
    pub(crate) quota_activation: sched::rwsem::RwSem<()>,
    pub(crate) claimed_blocks: ::core::sync::atomic::AtomicU64,
    /// Logical filesystem blocks reserved by delayed allocation. This is the
    /// live diagnostic count; transient immediate-allocation claims are not
    /// included.
    pub(crate) delayed_blocks: ::core::sync::atomic::AtomicU64,
    /// Allocation scans that exhausted the three-retry recovery limit.
    pub(crate) sra_exceeded_retry_limit: ::core::sync::atomic::AtomicU64,
    pub(crate) allocator_controls: controls::AllocatorControls,
    pub(crate) sb_update: sb_update::SuperblockUpdate,
    pub(crate) log_controls: log_control::LogControls,
    pub(crate) err_report_sec: ::core::sync::atomic::AtomicU32,
    pub(crate) error_report_active: sched::live::Mutex<()>,
    pub(crate) error_report_generation: ::core::sync::atomic::AtomicU64,
    /// Emergency metadata reserve in filesystem clusters. The allocator and
    /// sysfs control share this one live owner.
    pub(crate) reserved_clusters: ::core::sync::atomic::AtomicU64,
    pub(crate) system_zones: Vec<(u64, u64)>,
    /// Metadata and internal journal blocks excluded by BSD statfs.
    pub(crate) overhead_blocks: u64,
    pub(crate) state: Spinlock<MountState, SuperblockLockClass>,
    /// Sleepable ownership locks for allocation groups. Linux's
    /// `ext4_lock_group()` protects one group's bitmap and descriptor while
    /// unrelated groups continue concurrently.
    /// # Lk: leaf — taken before `state` or metadata writer locks.
    pub(crate) group_locks: Spinlock<alloc::collections::BTreeMap<u32, Arc<sched::live::Mutex<()>>>, SuperblockLockClass>,
    /// Owner for the cached group-descriptor buffer. Multiple groups can
    /// share one filesystem GDT block; this leaf prevents a concurrent RMW
    /// from publishing a descriptor image assembled from stale bytes.
    pub(crate) gdt_lock: sched::live::Mutex<()>,
    /// Serializes background filesystem I/O with the last superblock shutdown.
    pub(crate) background_active: sched::live::Mutex<WritebackState>,
    /// Sole in-memory owner of this superblock's MMP claim and updater state.
    pub(crate) mmp: alloc::sync::Arc<mmp::MmpOwner>,
    /// Serializes the orphan chain and slot allocation across concurrent journal handles.
    pub(crate) orphan_lock: sched::live::Mutex<()>,
    pub(crate) quota_sb: Spinlock<Weak<vfs::SuperBlock>, SuperblockLockClass>,
    /// This volume's error history, seeded at open from the superblock and
    /// extended by every filesystem error this mount finds. Lives on the mount
    /// rather than beside the reports that read it, because the recorder and
    /// the readers must not be able to disagree about it.
    /// # Lk: leaf — taken only to read or add one event.
    pub(crate) err: Spinlock<crate::errstat::ErrRecord, SuperblockLockClass>,
    #[cfg(not(target_os = "oxide-kernel"))]
    pub(crate) faults: faults::HostedFaults,
    /// Reentrant transaction gate — serializes EVERY top-level mutating op
    /// (create/write/unlink/truncate/alloc_block/…), not just creates, so
    /// concurrent tasks/CPUs cannot (a) read the same group bitmap and
    /// double-allocate one inode/block (Linux `ext4_lock_group`) nor (b) race
    /// the shared `MountState.running_buffers` transaction lifecycle. `run_journaled`
    /// acquires it at the OUTERMOST scope keyed on the current context
    /// (`ctx_id`); nested same-context calls bump `txn_depth` and join without
    /// re-locking; concurrent contexts wait until free. `txn_owner`==0 ⇒ free.
    /// # Lk: outermost (held across the whole `run_journaled` scope + commit).
    pub(crate) txn_owner: ::core::sync::atomic::AtomicU64,
    pub(crate) txn_depth: ::core::sync::atomic::AtomicU32,
    /// Sleep queue for contexts blocked behind [`Self::txn_owner`]. Release
    /// clears the owner before waking so every resumed waiter retries the same
    /// atomic claim predicate.
    pub(crate) txn_wait: sched::live::WaitList,
    /// True while `commit_batch_for` is ordering data and draining the
    /// metadata transaction. Dirty-data writeback can itself perform journaled
    /// writes; those writes must not recursively start another batch commit.
    /// Linux's ordered-data phase completes writeback before the metadata
    /// commit, so nested `maybe_commit_batch` calls defer to this owner.
    pub(crate) commit_owner: ::core::sync::atomic::AtomicU64,
    /// The running batch has grown past its block budget and wants a commit.
    /// Set by the operation that filled it and cleared by the commit; the
    /// operation does NOT commit on its own stack. Committing there put the
    /// journal write, the ordered-data flush and the block layer underneath
    /// whatever directory operation happened to be the one that tipped the
    /// batch over — which is how a `rename` came to be the kernel's deepest
    /// call path.
    /// Journal publication failed. Further updates on this mounted journal are refused.
    pub(crate) journal_aborted: Arc<::core::sync::atomic::AtomicBool>,
    /// Filesystem-wide forced-shutdown transition. Distinct from journal abort:
    /// the default mode quiesces writers without aborting the clean journal.
    pub(crate) forced_shutdown: ::core::sync::atomic::AtomicBool,
    /// Serializes forced shutdown and explicit journal checkpoint operations.
    pub(crate) ioctl_control: sched::live::Mutex<()>,
    pub(crate) resize_owner: ::core::sync::atomic::AtomicU64,
    /// Pending persistence hint; err remains the sole error-history owner.
    pub(crate) error_record_dirty: AtomicBool,
    pub(crate) batch_full: ::core::sync::atomic::AtomicBool,
    /// Waiters blocked by the running transaction's hard credit ceiling.
    /// The periodic committer wakes them after retiring the transaction.
    pub(crate) batch_wait: sched::live::WaitList,
    /// The mount options in force. SOLE owner of this mount's option truth:
    /// Linux keeps them in the per-superblock info every ext4 function reaches
    /// through its inode's superblock, which is why every layer can read them.
    /// They live HERE and not one layer up because the consumers are here — the
    /// directory-growth ceiling, the discard on block free, the journal's I/O
    /// priority and its data-ordering mode are all decided below the VFS-facing
    /// state object, which could not see an option it owned itself.
    /// # Lk: leaf — takes nothing, and never taken while `state` is held.
    pub(crate) opts: Spinlock<crate::mount_opts::Ext4SbOpts, SuperblockLockClass>,
    /// Hosted-test override of the allocating context's credentials. There is
    /// no running task under `cargo test`, so without it every hosted
    /// allocation is the kernel's own and the reserve gate can only ever be
    /// exercised from the admitted side.
    /// # Lk: leaf.
    #[cfg(not(target_os = "oxide-kernel"))]
    pub(crate) test_cred: Spinlock<Option<crate::balloc::reserve::AllocCred>, SuperblockLockClass>,
}

impl Mount {
    /// Back-stamp the mount after it has been placed in its owning `Arc`.
    /// # C: O(1)
    pub(crate) fn install_self(&self, owner: &Arc<Self>) {
        *self.self_ref.lock() = Arc::downgrade(owner);
    }

    /// Snapshot of the options in force on this mount. # C: O(MAXQUOTAS)
    pub fn opts(&self) -> crate::mount_opts::Ext4SbOpts { self.opts.lock().clone() }

    /// The behavioural half of those options. Copy-out, so a consumer holds no
    /// lock while acting on the answer. # C: O(1)
    pub fn behaviour(&self) -> crate::mount_opts::Ext4Behaviour { self.opts.lock().behaviour }

    /// Persistent-memory aperture owned by the mounted block device.
    /// # C: O(1)
    pub(crate) fn dax_region(&self) -> Option<block::DaxRegion> {
        (self.sb.block_size as u64 == hal::PAGE_SIZE_BYTES).then(|| self.dev.dax_region()).flatten()
    }

    /// Linux `ext4_should_enable_dax`: DAX is an inode policy only when the
    /// block device owns a byte-addressable aperture and the layout can be
    /// represented by the direct-access path.
    /// # C: O(1)
    pub(crate) fn inode_dax_enabled(&self, mode: u16, flags: u32) -> bool {
        let regular = u32::from(mode) & u32::from(crate::inode::S_IFMT) == u32::from(crate::inode::S_IFREG);
        regular && dax_layout_supported(flags) && self.dax_region().is_some()
            && self.behaviour().dax != crate::mount_opts::DaxMode::Never
            && !self.inode_data_mode(mode, flags).journals_data()
            && (self.behaviour().dax == crate::mount_opts::DaxMode::Always
                || flags & vfs::inode::FS_DAX_FL != 0)
    }

    /// Replace the option state wholesale. Only the option path calls this,
    /// and only with a context that has already been accepted in full.
    /// # C: O(MAXQUOTAS)
    pub(crate) fn set_opts(&self, next: crate::mount_opts::Ext4SbOpts) { *self.opts.lock() = next; }

    /// Credentials the next block allocation is charged to. # C: O(len(groups))
    pub(crate) fn alloc_cred(&self) -> crate::balloc::reserve::AllocCred {
        #[cfg(not(target_os = "oxide-kernel"))]
        if let Some(c) = self.test_cred.lock().clone() { return c; }
        crate::balloc::reserve::current_alloc_cred()
    }
}

/// Linux `ext4_should_enable_dax` refuses layouts whose bytes have another
/// owner or transform. Inline data, encryption, and fs-verity must remain on
/// their respective buffered/verification paths; DAX cannot bypass them.
/// # C: O(1)
fn dax_layout_supported(flags: u32) -> bool {
    flags & (crate::inode::EXT4_INLINE_DATA_FL
        | crate::inode::flags::EXT4_ENCRYPT_FL
        | crate::inode::flags::EXT4_VERITY_FL) == 0
}

#[cfg(test)]
mod tests {
    use super::dax_layout_supported;
    use crate::inode::flags::{EXT4_ENCRYPT_FL, EXT4_VERITY_FL};
    use crate::inode::EXT4_INLINE_DATA_FL;

    #[test]
    fn dax_refuses_inline_encrypted_and_verified_layouts() {
        assert!(dax_layout_supported(0));
        for flags in [EXT4_INLINE_DATA_FL, EXT4_ENCRYPT_FL, EXT4_VERITY_FL] {
            assert!(!dax_layout_supported(flags));
        }
    }
}
