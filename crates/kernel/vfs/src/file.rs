// `File` per `16§5`. The kernel-side handle that an FD entry points
// to: cached inode / dentry, current position, open flags. Per-process
// FD table lives in `fdtable.rs`.
//
// Module manifest:
// - `mode`: Linux FMODE bits, mutable F_SETFL mask, seek selectors.
// - `readahead`: `file_ra_state` and per-open readahead sizing.
// - `hooks`: fsnotify/inotify close/open/read/write and clone hook registry.
// - `lock_wait`: typed scheduler hooks for blocking POSIX/BSD file locks.
// - `async_notify`: fasync/SIGIO owner delivery registry.
// - `lease`: lease and dnotify registries plus per-file lease methods.
// - `lease_policy`: lease flavour / break-state / set-lease validation decisions.
// - `deleg`: delegation breaking on mutation (the non-open half of a break).
// - `model`: constructors, path/accessors, flags, version, readahead methods.
// - `io`: scalar read/write/seek plus readv and positional data paths.
// - `write_iter`: kernel-buffer and deferred-source cursor writes.
// - `iocb`: per-operation `RWF_*` write modifiers (append/nowait).
// - `lifetime`: `Drop`, `get_file`, `fput`, `iput`, and `Debug`.
// - `epoll`: weak eventpoll backlinks released from final `File::drop`.
// - `open`: post-lookup open/install helpers.
// - `fsync`: `vfs_fsync_range`, `generic_write_sync`, errseq wb-err harvest.
// - `fsmap`: typed `FS_IOC_GETFSMAP` dispatch through the open operation table.

extern crate alloc;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use core::sync::atomic::{AtomicU32, AtomicU64};

use sync::{Spinlock, TaskList as FileLinkClass};

use crate::dentry::Dentry;
use crate::file_ops::FileOps;
use crate::inode::InodeRef;

mod async_notify;
mod cleanup;
mod handle;
pub use cleanup::{drain_delayed_files, set_file_cleanup_hooks};
pub(crate) use cleanup::drain_delayed_files_count;
pub use handle::{FileHandle, FileRef, WeakFile, fput_close_sync};
mod cred;
mod deleg;
mod epoll;
mod hooks;
mod io;
mod write_iter;
mod iocb;
mod lease;
mod lease_policy;
mod lock_wait;
mod lifetime;
mod model;
mod mode;
mod pos_lock;
mod kernel_open;
mod open;
pub(crate) use open::publish_open_dentry;
pub(crate) mod readahead;
mod fsync;
mod fsmap;
mod tty_audit;

pub use async_notify::{band_for, owner_type, deliver as deliver_fasync, fasync_register, fasync_registered, fasync_unregister, kill_fasync, reason, reason_for_mask, set_sigio_hook, sicode_for, AsyncSignal, SIGIO, SIGURG};
pub use cred::FileCred;
pub(crate) use tty_audit::fire_tty_audit;
pub use tty_audit::{arm_tty_audit, set_tty_audit_hook, tty_audit_armed, TtyAuditFacts, TtyAuditHook};
pub use epoll::FileEpollLink;
pub use hooks::{fire_clone_hook, fire_dirent_create, fire_dirent_delete, fire_dirent_observers, fire_dirent_observers_for, fire_fs_error, set_access_hooks_active, set_fs_error_hook, fire_delete_self_hook, fire_inode_evict_hook, fire_setattr_hook, set_clone_hook, set_close_hook, set_dirent_create_hook, set_delete_self_hook, set_dirent_delete_hook, set_dirent_observer_hook, set_inode_evict_hook, set_drop_hook, set_open_hook, set_read_hook, set_setattr_hook, set_write_hook, DIRENT_ATTRIB, DIRENT_CREATE, DIRENT_DELETE, DIRENT_MODIFY, DIRENT_MOVED_FROM, DIRENT_MOVED_TO};
pub use deleg::{break_deleg, break_deleg_wait, set_deleg_wait_hook, try_break_deleg, DelegBreakWaitHook, DelegatedInode};
pub use lease::{add_lease_conflict, dnotify_emit, dnotify_register, dnotify_registered, dnotify_unregister, lease_break_signal, lease_conflict, lease_force_break, lease_register, lease_registered, lease_unregister, DN_ACCESS, DN_ATTRIB, DN_CREATE, DN_DELETE, DN_MODIFY, DN_RENAME, LEASE_BREAK_NS};
pub use lease_policy::{getlease_report, may_lease, open_conflicts, setlease_check, LeaseKind, LeaseTarget, FL_DELEG, FL_LEASE, FL_NONE};
pub use lock_wait::{clear_file_lock_wait_hooks, file_lock_interrupted, file_lock_park, file_lock_schedule, file_lock_wake, set_file_lock_wait_hooks};
pub use lifetime::{fput, get_file, iput};
pub use mode::{Fmode, SeekFrom};
pub use kernel_open::kernel_open_at_root;
pub use open::{install_open_path, open_file_path, install_open_at, open_dentry_at, open_file_at, read_ref_for};
pub use readahead::FileRaState;
pub use iocb::WriteIocb;
pub use fsync::{iocb_sync_mode, fsync_slot_present, SyncMode, SYNC_TO_EOF};

pub(super) use async_notify::SIGIO_HOOK;
pub(super) use hooks::{fire_open_hook, fire_read_hook, fire_write_hook};
pub(super) use lease::F_UNLCK;
pub(super) use mode::{fmode_from_flags, O_ASYNC, SETFL_MASK};
pub(super) use readahead::{FileRa, DEFAULT_RA_PAGES, PAGE_SIZE};

/// Backing handle for an open file. Shared through `FileRef` so dup / fork
/// share the position cursor per POSIX (`15§2`).
pub struct File {
    retirement: crate::cleanup::Link<File>,
    inode:  InodeRef,
    /// `file->f_op` (Linux `struct file.f_op`) — the `file_operations` vtable
    /// SNAPSHOTTED from `inode->i_fop` at open. The data path
    /// (read/write/read_iter/…) dispatches through this cached table rather than
    /// re-reading `inode.i_fop()` each call, matching Linux's per-`struct file`
    /// `f_op` (a device open may even install a different `f_op` than the
    /// inode's; the snapshot is the open-time binding). # C: O(1)
    f_op: crate::OperationRef<dyn FileOps>,
    dentry: Arc<Dentry>,
    /// The open description pins its mount through final inode release.
    mnt: Option<crate::mount::MountPin>,
    /// `f_mode` (FMODE_*), derived from the open access mode once at
    /// construction. Immutable for the life of the open description.
    f_mode: Fmode,
    /// `FMODE_CREATED` — this open is the one that CREATED the file. Linux
    /// sets it inside `do_dentry_open`; here the create decision is known one
    /// frame up in the open syscall, so it is published separately and folded
    /// back into [`File::f_mode`], which stays the single reported `f_mode`.
    /// `fcntl(F_CREATED_QUERY)` is its consumer.
    f_created: ::core::sync::atomic::AtomicBool,
    /// `FMODE_RANDOM` — `POSIX_FADV_RANDOM` on this open. Same fold-back
    /// pattern as `f_created`: `f_mode` is fixed at construction, but
    /// `fadvise64(2)` mutates this bit under `f_lock` for the life of the
    /// description (`generic_fadvise`).
    f_random: ::core::sync::atomic::AtomicBool,
    /// `FMODE_NOREUSE` — `POSIX_FADV_NOREUSE` on this open. Same fold-back
    /// pattern as `f_random`; `vma_has_recency` reads it back through
    /// [`File::f_mode`].
    f_noreuse: ::core::sync::atomic::AtomicBool,
    /// `f_cred` — opener's credentials snapshot (Linux `file->f_cred`).
    /// Lets a deferred read/write enforce without re-reading task creds.
    f_cred: FileCred,
    /// `file->private_data` — per-fd driver/anon-inode state slot.
    /// Default 0; opaque to the VFS core.
    private_data: AtomicU64,
    /// Revocation epoch SAMPLED from the device at open — the per-open half of
    /// a device revoke (Linux swaps `filp->f_op` to a dead vtable on every file
    /// in the device's open-file list, which is per-open state reached through
    /// the vtable pointer). The device owns the counter and is the only source
    /// of truth; this word is a sample, exactly as `f_wb_err` samples the
    /// address space's `wb_err` at open. A description whose sample predates
    /// the device's current epoch has been revoked and stays revoked for its
    /// whole life, no matter how many later opens the device serves.
    /// `0` = this description is not bound to a revocable device.
    f_revoke_gen: AtomicU64,
    /// Exact device driver selected by a successful open. The retained driver
    /// owns every later file operation and final release; registry changes do
    /// not retarget an already-open description.
    opened_device: Spinlock<Option<crate::devnode::OpenedDevice>, FileLinkClass>,
    pos:    AtomicU64,
    /// `f_pos_lock` (Linux `struct file.f_pos_lock`, set for FMODE_ATOMIC_POS
    /// files). Serializes the pos-read -> I/O -> pos-update region in
    /// `read`/`write` so concurrent ops on a shared (dup / CLONE_FILES) open
    /// file description cannot interleave the cursor. Guards the separate
    /// `pos` atomic — payload is `()`. Only taken for seekable files
    /// (regular/directory); non-seekable I/O may park and ignores `pos`.
    ///
    /// A SLEEPING mutex, as in the reference, and not for tidiness: the region
    /// it covers submits block I/O and waits for the device, so its owner
    /// parks off-CPU inside the critical section. A spinning lock there hands
    /// the CPU away while still held, and every later reader of the same
    /// description then spins for a lock whose owner is not running — a wedge
    /// nothing on a single-CPU machine can break.
    f_pos_lock: pos_lock::FilePosLock,
    /// `f_ra` readahead window (Linux `struct file.f_ra`). Spinlock-guarded so
    /// the on-demand advance is atomic against a dup'd / shared description.
    f_ra: Spinlock<FileRaState, FileRa>,
    flags:  AtomicU32,
    /// `f_wb_err` — snapshot of the inode address_space's `wb_err` taken at
    /// open, advanced by `file_check_and_advance_wb_err`.
    /// This is what makes `fsync` report a writeback error EXACTLY ONCE per
    /// open file description.
    f_wb_err: AtomicU32,
    /// `f_sb_err` — the same, against the superblock's `s_wb_err`, read by
    /// `syncfs(2)`. Kept separate from
    /// `f_wb_err` because the two are advanced by different syscalls.
    f_sb_err: AtomicU32,
    /// Currently-held flock kind: 0=none, 1=LOCK_SH, 2=LOCK_EX. Used
    /// by the kernel-side flock registry to find which lock to drop
    /// when the last reference to this open-file-description goes
    /// away (Drop impl below).
    pub flock_op: AtomicU32,
    /// F_GETOWN/F_SETOWN target: positive = tid, negative = -pgid, 0 = none
    /// (Linux `f_owner.pid`). SIGIO/SIGURG routes here on fasync; the credential
    /// snapshot lives in `owner_creds`, the delivery signal in `f_sig`.
    pub owner: ::core::sync::atomic::AtomicI32,
    /// `f_owner.pid_type` — which kind of id `owner` names, so `F_GETOWN_EX`
    /// round-trips what `F_SETOWN_EX` stored and delivery targets the right
    /// set. `0` = `F_OWNER_TID` (one thread), `1` = `F_OWNER_PID` (the whole
    /// process), `2` = `F_OWNER_PGRP`. Inferring it from `owner`'s sign, which
    /// is what this did before, cannot distinguish TID from PID at all.
    owner_type: ::core::sync::atomic::AtomicI32,
    /// `f_owner` credential snapshot (Linux `struct fown_struct.uid/.euid`)
    /// captured at `F_SETOWN`, so a deferred SIGIO permission-checks against
    /// the credentials that requested ownership, not those current when the
    /// signal fires. Packed `uid << 32 | euid`. The `Cred` subset carries one
    /// id, so uid==euid here until a separate euid lands.
    owner_creds: AtomicU64,
    /// `F_SETSIG`/`F_GETSIG` (Linux `f_owner.signum`): the signal delivered on
    /// async-I/O readiness; `0` = the default `SIGIO` (data) / `SIGURG` (OOB).
    f_sig: ::core::sync::atomic::AtomicI32,
    /// `fasync_struct.fa_fd` — the descriptor number `O_ASYNC` was enabled on,
    /// delivered to the handler as `si_fd`. Linux records it in
    /// `fasync_insert_entry` from the `f_op->fasync` argument; `-1` until then.
    fa_fd: ::core::sync::atomic::AtomicI32,
    /// The ONE lease word of this open file description: the FLAVOUR held
    /// (plain lease via `F_SETLEASE`, delegation via `F_SETDELEG`), the type
    /// (`F_RDLCK`(0) read / `F_WRLCK`(1) write / `F_UNLCK`(2) none), and any
    /// outstanding break. A lease and a delegation are one object seen through
    /// two commands, so they share one word — a second field beside this one
    /// could disagree with it. Layout and every decision over it: `lease_policy`.
    lease: ::core::sync::atomic::AtomicI32,
    /// `F_NOTIFY` (dnotify) directory-change watch mask (Linux `dnotify_struct
    /// .dn_mask`): the `DN_*` events this directory fd wants `F_SETSIG`/`SIGIO`
    /// for. `0` = no watch. `F_NOTIFY` is additive unless the caller passes a
    /// zero arg (clear). Storage + validation only; the event delivery rides
    /// the dnotify follow-up (needs dir-mutation hooks, cross-lane).
    dnotify_mask: AtomicU32,
    /// Linux `FMODE_NEED_UNMOUNT`: this fd is the only thing holding an
    /// anonymous mount (`fsmount(2)`), so closing it without a `move_mount(2)`
    /// must dissolve that mount. Holds the mount id, 0 for every other file.
    /// Re-checked at teardown rather than trusted: a mount that has since been
    /// grafted belongs to the tree and must survive its creating fd.
    need_unmount: AtomicU64,
    /// `file->f_version` (Linux): inode change-version this open last observed;
    /// directory readers compare it vs `inode->i_version` to drop a stale cursor.
    f_version: AtomicU64,
    /// `F_GET_RW_HINT`/`F_SET_RW_HINT` write-life hint (Linux
    /// `file->f_write_hint` / `inode->i_write_hint`): `RWH_WRITE_LIFE_*`
    /// (`NOT_SET`=0 / `NONE`=1 / `SHORT`=2 / `MEDIUM`=3 / `LONG`=4 /
    /// `EXTREME`=5). Advisory storage forwarded to a hinting block backend;
    /// default `0`. # C: O(1)
    rw_hint: AtomicU64,
    /// Linux `file->f_ep`: weak backlinks to epitems watching this open file
    /// description. Final `File::drop` drains them before backend teardown.
    epoll_links: Spinlock<Vec<(u32, Weak<dyn FileEpollLink>)>, FileLinkClass>,
    /// Sandbox rights recorded when this description was opened. Operations
    /// that are decided at open but exercised later (truncation, device
    /// control) read this instead of re-evaluating policy, so an fd keeps the
    /// rights it was opened with even after it is passed to another process or
    /// after the opener sandboxes itself further. All-ones means unrestricted,
    /// which is what every description that never passed a policy check keeps.
    landlock_access: AtomicU64,
}
