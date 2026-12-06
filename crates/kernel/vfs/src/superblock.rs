// `struct super_block` per `16§2` — one per mounted filesystem instance.
//
// Module manifest:
// - `registry`: anon device allocation and global superblock registry.
// - `flags`: Linux `SB_*`, freeze, max-size, and timestamp constants.
// - `ops`: `SuperOps`, `FileSystemType`, and statfs payload.
// - `model`: constructors and core superblock fields/accessors.
// - `icache`: inode-cache, alias, nlink, dirty-state, and eviction helpers.
// - `stat`: statfs and `/proc` display hook pass-throughs.
// - `attrs`: flags, active refs, write limits, UUID, and timestamp attributes.
// - `lifecycle`: sync, freeze/thaw, shutdown, and `put_super`.
// - `userns`: `s_user_ns` stamping and the mounting-namespace probe.
// - `encoding`: `s_encoding`/`s_encoding_flags` -- the instance's name encoding.
// - `fscrypt`: `s_cop` callbacks and filesystem encryption facts.

extern crate alloc;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64};
use sync::{RwLock, Spinlock, Superblock as SbClass};

use crate::dentry::Dentry;
use crate::inode::{Inode, InodeRef};
use crate::quota::QuotaInfo;
use crate::rwsem::VfsRwsem;
use crate::types::Ino;

mod attrs;
mod remount;
mod encoding;
mod fscrypt;
mod flags;
mod icache;
mod lifecycle;
mod active;
pub use active::ActiveSuper;
mod model;
mod ops;
mod registry;
mod stat;
mod userns;

pub use flags::{MAX_LFS_FILESIZE, NSEC_PER_SEC, SB_ACTIVE, SB_BORN, SB_DIRSYNC, SB_FREEZE_COMPLETE, SB_FREEZE_FS, SB_FREEZE_PAGEFAULT, SB_FREEZE_WRITE, SB_I_NODEV, SB_I_NOEXEC, SB_I_NOIDMAP, SB_I_RESTRICTED_VARIANT, SB_I_USERNS_REQUIRED, SB_I_VERSION, SB_KERNMOUNT, SB_LAZYTIME, SB_MANDLOCK, SB_NOATIME, SB_NODEV, SB_NODIRATIME, SB_NOEXEC, SB_NOSUID, SB_NOUSER, SB_POSIXACL, SB_RDONLY, SB_SILENT, SB_SYNCHRONOUS, SB_UNFROZEN, TIME64_MAX, TIME64_MIN};
pub use encoding::{encoding_errno, SB_ENC_STRICT_MODE};
pub use fscrypt::{FscryptFacts, FscryptOperations};
pub use ops::{FileSystemType, SbStatFs, SimpleSuperOps, SuperOps};
pub(crate) use registry::{discard_anon_dev, register_anon_super, sget_checked, sget_keyed_checked};
pub use registry::{fs_supers, iterate_supers, next_anon_dev, register_super, sb_by_dev, sb_iterable, sget, sget_result, sget_reused};
pub use userns::{clear_current_user_ns_hook, set_current_user_ns_hook};
pub(crate) use registry::alloc_anon_minor;
// `current_user_ns()` for the layers that need the CALLER's user namespace, not
// the superblock's: the mount-namespace constructor decides slave propagation on
// exactly this comparison.
pub(crate) use userns::mounting_user_ns;

type FreezeParkHook = fn(usize);
type FreezeScheduleHook = fn();
type FreezeWakeHook = fn(usize);

struct FreezeWaitHooks {
    park:     Option<FreezeParkHook>,
    schedule: Option<FreezeScheduleHook>,
    wake:     Option<FreezeWakeHook>,
}

static FREEZE_WAIT_LOCK: Spinlock<(), SbClass> = Spinlock::new(());
static FREEZE_WAIT_HOOKS: Spinlock<FreezeWaitHooks, SbClass> = Spinlock::new(FreezeWaitHooks {
    park: None, schedule: None, wake: None,
});

/// Install sb-freeze wait hooks. VFS owns freeze state; sched owns task parking.
/// # C: O(1)
pub fn set_freeze_wait_hooks(park: FreezeParkHook, schedule: FreezeScheduleHook, wake: FreezeWakeHook) {
    *FREEZE_WAIT_HOOKS.lock() = FreezeWaitHooks { park: Some(park), schedule: Some(schedule), wake: Some(wake) };
}

/// Clear sb-freeze wait hooks for hosted tests that install process-global hooks.
/// # C: O(1)
pub fn clear_freeze_wait_hooks() {
    *FREEZE_WAIT_HOOKS.lock() = FreezeWaitHooks { park: None, schedule: None, wake: None };
}

fn freeze_wait_hooks() -> FreezeWaitHooks {
    let h = FREEZE_WAIT_HOOKS.lock();
    FreezeWaitHooks { park: h.park, schedule: h.schedule, wake: h.wake }
}

/// `struct super_block`. One per mounted fs instance (`16§2` inv 3).
pub struct SuperBlock {
    /// `s_op` — super_operations vtable.
    pub s_op: Arc<dyn SuperOps>,
    /// `s_type` — file_system_type backref.
    pub s_type: Arc<dyn FileSystemType>,
    /// `s_magic` reported by statfs `f_type`.
    pub s_magic: u64,
    /// `s_dev` — the `st_dev` every inode on this SB reports.
    pub s_dev: u64,
    /// `s_user_ns` — the user namespace this instance's ids are expressed in,
    /// stamped from the MOUNTING task at construction. Quota ids arriving from
    /// userspace are translated INTO it and reported back OUT of it, so an id
    /// with no mapping here is `EINVAL` rather than silently aliasing another
    /// account. A pin, not an active reference: an instance outlives the
    /// namespace's membership in the active tree but must keep its id maps
    /// readable for as long as ids cross this boundary.
    pub s_user_ns: namespace_identity::NamespacePin,
    /// `s_blocksize`.
    pub s_blocksize: u32,
    /// `s_flags` — mount RO/option bits + lifecycle (`SB_BORN`/`SB_ACTIVE`).
    /// Atomic so a future sb-level remount (`remount_fs`) flips `SB_RDONLY`
    /// without rebuilding the SB. # consumers: D16 remount.
    s_flags: AtomicU64,
    /// `s_iflags` — the KERNEL-INTERNAL superblock flag word (`SB_I_*`), a space
    /// DISJOINT from the user-visible `SB_*` bits in `s_flags`. Stamped at
    /// fill-super from [`crate::fs::FileSystem::s_iflags`] (Linux does it in each
    /// backend's `fill_super`) and never user-settable, which is exactly why
    /// `mount_too_revealing` may trust it. # consumers: path_noexec,
    /// may_open_dev, mount_too_revealing.
    s_iflags: AtomicU64,
    /// `s_active` — active reference count (Linux `super_block.s_active`). A
    /// freshly filled+mounted SB starts at 1; each extra live mount sharing this
    /// instance (sget reuse / bind clone) grabs one via [`SuperBlock::grab_active`]
    /// (`atomic_inc_not_zero`). [`SuperBlock::deactivate_super`] drops one, and
    /// the LAST drop (1→0) runs `generic_shutdown_super` (sync + `put_super`).
    /// This is the refcount the mount table's O(N) `Arc::ptr_eq` scan stands in
    /// for (mount.rs D6). # consumers: D6 last-umount teardown, sget sb sharing.
    s_active: AtomicU32,

    /// `s_maxbytes` — largest file size this fs can represent (write-path cap).
    pub(crate) s_maxbytes: AtomicU64,
    /// `s_max_links` — zero means unlimited; nonzero caps hardlinks in `vfs_link`.
    pub s_max_links: AtomicU32,
    /// Next `i_generation` to hand an inode this instance builds WITHOUT a
    /// backend-supplied one. An on-disk filesystem stores a generation per
    /// inode and passes it verbatim; an in-memory one has nowhere to keep it,
    /// so the instance mints a monotonically increasing value instead. That is
    /// enough for the property `name_to_handle_at`/`open_by_handle_at` need —
    /// two inodes that reuse one number are distinguishable — because an
    /// in-memory instance does not survive a reboot for a handle to outlive.
    s_next_generation: AtomicU32,
    /// `s_time_gran` — timestamp granularity in ns (Linux `sb->s_time_gran`),
    /// set at `fill_super` ([`SuperBlock::set_time_gran`]) and consulted by
    /// [`SuperBlock::timestamp_truncate`] to floor inode atime/mtime/ctime to
    /// what the backend can persist (ext4 1ns, ext2/FAT 1s/2s). Atomic to match
    /// this struct's other mount-time-mutable fields and allow a remount/fill to
    /// publish it without rebuilding the SB. # consumers: inode setattr rounding.
    s_time_gran: AtomicU32,
    /// Filesystem timestamps use the multigrain ctime/mtime query contract.
    /// Ext4 enables this at fill-super; other filesystems retain coarse stamps.
    s_mgtime: AtomicBool,
    /// `s_time_min` — earliest seconds-since-epoch this fs can store (Linux
    /// `sb->s_time_min`). A backend whose on-disk timestamp field is narrower
    /// than `time64_t` (ext4 = -0x80000000 ≈ year 1901) publishes it at
    /// `fill_super` ([`SuperBlock::set_time_range`]); [`Self::timestamp_truncate`]
    /// CLAMPS a setattr time up to it so an out-of-range timestamp is pinned to
    /// the representable floor rather than wrapping on disk. Default
    /// [`TIME64_MIN`] (no clamp). # consumers: inode setattr clamping.
    s_time_min: AtomicI64,
    /// `s_time_max` — latest seconds-since-epoch this fs can store (Linux
    /// `sb->s_time_max`; ext4 32-bit = 0x37fffffff ≈ year 2446). The upper
    /// counterpart to [`Self::s_time_min`]: [`Self::timestamp_truncate`] clamps a
    /// future-dated setattr DOWN to it. Default [`TIME64_MAX`] (no clamp).
    /// # consumers: inode setattr clamping.
    s_time_max: AtomicI64,
    /// `s_writers.frozen` — current freeze level (`SB_UNFROZEN`..`SB_FREEZE_COMPLETE`).
    /// `freeze_super`/`thaw_super` ratchet it; `sb_start_write` gates on it.
    s_writers_frozen: AtomicU32,
    /// In-flight holders indexed by WRITE, PAGEFAULT, and FS admission level.
    /// Each stage drains only its own class before the next stage closes.
    s_writers_count: [AtomicU32; 3],
    s_readonly_remount: core::sync::atomic::AtomicBool,
    s_mounts: crate::irq_lock::IrqLock<BTreeMap<u64, Weak<crate::mount::Mount>>, SbClass>,
    /// `s_id` — `"/dev/vda1"`, `"tmpfs"`; `/proc/mounts` source column.
    pub s_id: String,
    /// `s_sysfs_name` — programmatic handle under `/sys/fs/<fstype>/...`.
    /// Distinct from `s_id`: Linux uses `s_id` for human/debug identity and
    /// this field for `FS_IOC_GETFSSYSFSPATH`. Empty means unsupported.
    s_sysfs_name: Spinlock<String, SbClass>,
    /// `s_uuid` (Linux `super_block.s_uuid`, a `uuid_t`) + `s_uuid_len` — the
    /// on-disk filesystem UUID a backend reads from its superblock at
    /// `fill_super` ([`SuperBlock::set_uuid`]). All-zero / `len == 0` ⇒ the fs
    /// has no UUID. Consumed by `name_to_handle_at`
    /// FID generation and the `STATX_ATTR`/`/proc` UUID display. Locked because
    /// it is set after construction (like `s_root`) without rebuilding the SB.
    s_uuid: Spinlock<([u8; 16], u8), SbClass>,
    /// `s_root` — the ROOT DENTRY (strong; see CYCLE NOTE).
    s_root: RwLock<Option<Arc<Dentry>>, SbClass>,
    /// `s_umount` — Linux superblock rwsem analogue; quota on/off take it
    /// exclusive, other targeted quota ops take it shared.
    s_umount: VfsRwsem<SbClass>,
    /// Serializes parent topology while a cross-directory rename is in progress.
    pub(crate) s_vfs_rename_mutex: VfsRwsem<SbClass>,
    /// `s_fs_info` — backend-private state slot (Linux `super_block.s_fs_info`):
    /// the ext4 on-disk-sb struct / tmpfs arena / pseudo-fs context a backend
    /// hangs off its instance. Typed `Arc<dyn Any>` like `inode.i_private`;
    /// `fill_super` installs the concrete state via [`Self::set_fs_info`] and a
    /// backend reads it back through the downcasting [`Self::fs_info_as`]. Locked
    /// because Linux sets it AFTER `alloc_super` (post-construction), so the slot
    /// is replaceable without rebuilding the SB. # consumers: per-fs state.
    s_fs_info: Spinlock<Arc<dyn Any + Send + Sync>, SbClass>,
    /// `s_cop` -- filesystem callbacks consumed by the common fscrypt owner.
    /// Policy, key, and ioctl semantics never live behind this slot.
    s_cop: Spinlock<Option<Arc<dyn FscryptOperations>>, SbClass>,
    /// `s_master_keys` — one fscrypt-owned master-key registry for this
    /// filesystem instance. Filesystem-private state must not duplicate it.
    s_master_keys: Spinlock<Option<Arc<dyn Any + Send + Sync>>, SbClass>,
    /// `s_security` — the composite LSM superblock blob. VFS owns the slot;
    /// the installed LSM owns the concrete value behind it.
    s_security: Spinlock<Arc<dyn Any + Send + Sync>, SbClass>,
    /// Per-instance inode cache (`iget`/`ilookup`/`iput`) keyed by `ino`. Each
    /// [`IcacheEntry`] is a `Weak<Inode>` + the inode's `i_dentry` ALIAS list;
    /// the lifecycle state (`i_state`/`i_count`/`__i_nlink`) lives on the
    /// concrete inode itself (post-KEYSTONE), not in the slot.
    pub(crate) icache: Spinlock<BTreeMap<Ino, IcacheEntry>, SbClass>,
    /// `s_inodes_wb` — STRONG-pin list of every inode carrying an `I_DIRTY` bit
    /// (Linux's per-bdi/`sb` writeback list holds a reference until writeback
    /// cleans it, so a dirty inode is NOT freed before its metadata hits the
    /// backend). Keyed by `ino`; the `Arc` here is the writeback ref, not any
    /// caller's. `mark_inode_dirty` (clean→dirty) inserts, writeback /
    /// `clear_inode` / `iput` (dirty→clean) removes. Driven from `superblock_wb.rs`.
    pub(crate) s_wb: Spinlock<BTreeMap<Ino, InodeRef>, SbClass>,
    /// `s_dquot` — superblock quota state and dquot cache.
    pub s_dquot: QuotaInfo,
    /// `s_encoding` — the Unicode version this instance normalizes and folds
    /// names under, packed as `maj<<16 | min<<8 | rev`; 0 = none, so names are
    /// opaque bytes and lookups are byte-exact. Set once at `fill_super` from
    /// the `casefold` mount option or the on-disk field, and read on every
    /// lookup in a casefolded directory. Stored as the version rather than as a
    /// loaded table so there is ONE record of what the instance declared.
    /// # consumers: generic_ci_d_hash, generic_ci_d_compare, strict name checks.
    s_encoding: AtomicU32,
    /// `s_encoding_flags` — `SB_ENC_STRICT_MODE` and nothing else so far: names
    /// that are not well formed for `s_encoding` are refused instead of being
    /// kept as opaque bytes.
    s_encoding_flags: AtomicU32,
    /// `s_wb_err` (Linux `struct super_block`): filesystem-wide writeback
    /// error latch. Every `mapping_set_error` on any inode of this mount also
    /// records here, so `syncfs(2)` can
    /// report a failure whose inode has since been evicted. Read against the
    /// per-description `f_sb_err` snapshot.
    pub s_wb_err: crate::errseq::Errseq,
}

/// One inode-cache slot. `Weak` everywhere so the cache never keeps an inode or
/// dentry alive past its last strong ref. The lifecycle state Linux keeps on
/// `struct inode` (`i_state`/`__i_nlink`/`i_count`) now lives IN the concrete
/// [`crate::inode::Inode`] — this slot is a pure `Weak<Inode>` + alias list.
pub(crate) struct IcacheEntry {
    /// The cached inode (Linux `struct inode`). `Weak` → reclaim on last drop.
    pub(crate) inode:   Weak<Inode>,
    /// `i_dentry` — the dentry aliases (hardlinks: one inode, many dentries).
    pub(crate) aliases: Vec<Weak<Dentry>>,
}
