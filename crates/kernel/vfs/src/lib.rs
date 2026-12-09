// Virtual File System — superblock / dentry / inode.
//
// Per docs/16 (FROZEN). Foundation lands here:
//   - shared types + errno (`types.rs`)
//   - `Inode` trait (`inode.rs`, v1 subset)
//   - `Dentry` (`dentry.rs`)
//   - `File` (`file.rs`) with read/write/seek + O_APPEND + O_RDONLY/WRONLY checks
//   - `FdTable` (`fdtable.rs`) with alloc/get/close/dup/dup2/CLOEXEC
//   - lexical path splitting (`path.rs`)
//
// Caches (`16§4` open-addressed hash + RCU), Superblock impls,
// Filesystem trait, mount table (`16§6`), full `Inode` surface, and
// `path_lookup` with symlink + RESOLVE_BENEATH + mount crossing all
// land in subsequent P1-N branches.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;
pub mod static_file;
pub use static_file::{StaticFileInode, make_static_file_inode};
#[cfg(any(test, feature = "hosted"))]
extern crate std;

pub mod atime;
pub mod dcache;
pub mod dentry;
pub mod errseq;
pub mod export;
pub mod devnode;
pub mod dirent;
pub mod readdir;
pub mod readdir_cookie;
mod irq_lock;
mod lazy_arc;
mod rwsem;
pub mod fdtable;
pub mod cleanup;
pub mod file;
pub mod fileattr;
pub mod file_ops;
pub mod getattr;
pub mod idmap;
pub mod inode;
pub mod inode_ops;
pub mod inode_times;
pub mod cachestat;
pub mod mapping;
pub mod memory_accounting;
pub mod setattr;
pub mod namei;
#[cfg(feature = "debug-resolve-cost")]
pub mod resolve_cost;
pub mod path;
pub mod fs;
pub mod mount;
pub mod mntns;
pub mod superblock;
pub mod sb_pin;
mod superblock_wb;
pub mod writeback;
pub mod timespec;
pub mod types;
pub mod open_flags;
mod operation_ref;
pub mod uapi;
pub mod poll_subs;
pub mod pseudo_ino;
pub mod fsnotify;
pub mod epoll_limits;
pub mod pipe_limits;
pub mod quota;
pub mod fsreserve;
pub mod fshalt;
pub mod fstimeout;
pub mod verity_keys;
pub mod xattr;
pub mod posix_acl;

pub use dcache::{d_add, d_add_negative, d_tmpfile, d_alloc, d_drop, d_drop_child, d_find_hashed_alias, d_instantiate, d_invalidate, d_lookup, d_make_root, d_move, d_obtain_alias, d_splice_alias, dget, dput};
pub use dentry::{Dentry, D_HASHED, D_NEGATIVE, D_ROOT};
// D12: RCU grace-period barrier — flush deferred dentry reclaim (`__d_free`
// via `sync::call_rcu`). Umount/teardown and tests that need the deferred
// `iput` to have run call this (Linux `rcu_barrier` in
// `generic_shutdown_super`).
pub use sync::rcu_barrier;
pub use namei::vfs_open_create_at;
pub use devnode::{BlockDevOps, CharDevOps, Devt, DeviceNodeData, init_special_inode, make_device_node_inode, make_fifo_inode, make_socket_inode, device_inode_open, device_inode_ioctl, device_inode_devt, opened_chrdev, opened_chrdev_ioctl, opened_chrdev_uring_cmd, opened_chrdev_uring_file_new, opened_chrdev_uring_file_drop, opened_chrdev_mmap_backing, opened_device_devt, lookup_blkdev, lookup_chrdev, register_blkdev, register_blkdev_region, register_chrdev, register_chrdev_region, alloc_chrdev_region, find_dynamic_major, unregister_blkdev, unregister_blkdev_region, unregister_chrdev, unregister_chrdev_region, mkdev, kdev_major, kdev_minor, new_encode_dev, new_decode_dev, huge_encode_dev, MINORBITS, MINORMASK};
pub use superblock::{ActiveSuper, FileSystemType, FscryptFacts, FscryptOperations, SbStatFs,
                     SimpleSuperOps, SuperBlock, SuperOps};
pub use namei::{read_abs, read_abs_flags, resolve_abs_flags, vfs_create_at, vfs_mkdir_at, path_lookup, path_lookup_path, path_lookup_cred, path_lookup_at_cred, path_lookup_owned_cred, mountpoint_lookup_owned_cred, path_lookup_at_root_cred, mountpoint_lookup_at_root_cred, mount_target_from_resolved_path, resolve_abs, resolve_path_dentry, set_root_dentry_provider, device_permission, may_open_dev_mount, may_open_dev, set_device_permission_hook, DevicePermissionHook, set_inode_mac_hook, set_inode_create_hook, set_inode_instantiated_hook, set_inode_init_security_anon_hook, inode_created, inode_instantiated, inode_init_security_anon, notify_inode_created, InodeMacHook, InodeCreateHook, InodeInstantiateHook, InodeInitSecurityAnonHook, inode_permission, inode_permission_idmapped, generic_permission, generic_permission_idmapped, may_open, may_create, may_create_in_sticky, may_delete, may_delete_dentry, may_link, may_link_source, may_linkat, Cred, LastType, LookupFlags, LinkTarget, MountTarget, Nameidata, VfsPath, GroupList, MAX_SYMLINK_DEPTH, MAY_EXEC, MAY_NOT_BLOCK, MAY_READ, MAY_WRITE, S_IALLUGO, S_ISUID, S_ISGID, S_IXGRP};
pub use dirent::{dirent64_pack, dirent64_reclen, DIRENT64_HEADER, dirent_pack, dirent_reclen, DIRENT_HEADER, DType};
pub use readdir::readdir_dots;
pub use readdir_cookie::{emit_by_cookie, name_cookie, CookieEntry};
pub use atime::{file_accessed, touch_atime};
pub use writeback::{dirtytime_expire_pass, inode_update_time, mark_inode_dirty, DIRTYTIME_EXPIRE_SECS};
pub use path::{path_from_bytes, path_into_bytes};
pub use fdtable::{FdTable, FD_TABLE_MAX, set_file_ref_drop_hook};
pub use file::{arm_tty_audit, set_tty_audit_hook, tty_audit_armed, TtyAuditFacts, TtyAuditHook, File, FileRef, WeakFile, FileHandle, FileCred, WriteIocb, FileEpollLink, Fmode, SeekFrom, SyncMode, SYNC_TO_EOF, iocb_sync_mode, fire_fs_error, set_access_hooks_active, set_fs_error_hook, fsync_slot_present, clear_file_lock_wait_hooks, file_lock_interrupted, file_lock_park, file_lock_schedule, file_lock_wake, fire_clone_hook, fire_dirent_create, fire_delete_self_hook, fire_dirent_delete, fire_dirent_observers, fire_dirent_observers_for, fire_inode_evict_hook, fire_setattr_hook, set_clone_hook, set_close_hook, set_dirent_create_hook, set_delete_self_hook, set_dirent_delete_hook, set_dirent_observer_hook, set_inode_evict_hook, set_drop_hook, set_file_lock_wait_hooks, set_open_hook, set_read_hook, set_setattr_hook, set_write_hook, DIRENT_ATTRIB, DIRENT_CREATE, DIRENT_DELETE, DIRENT_MODIFY, DIRENT_MOVED_FROM, DIRENT_MOVED_TO};
pub use inode::{Inode, InodeBuilder, InodeHold, InodeRef, SealCarrier, F_ALL_SEALS, F_SEAL_EXEC, F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, FileAttr, FiemapExtent, FileLockContext, nt_lock_range, NtLockCompletion, NtLockGrant, NtLockRange, STATUS_FILE_LOCK_CONFLICT, STATUS_RANGE_NOT_LOCKED, FlockKind, FlockTry, RECORD_END_MAX, RecordLock, RecordOwner, RecordTry, record_lock_block_on, record_lock_unblock, WindowsFileShare, WindowsShareContext, WindowsCloseContext, WindowsDeferredUnlink, WindowsFileAttributes, mapping_claim, FILE_APPEND_DATA, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM, FILE_EXECUTE, FILE_READ_DATA, FILE_WRITE_DATA, DELETE, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, SHARE_DELETE, SHARE_READ, SHARE_WRITE, get_next_ino, generic_update_time, inode_unlock, lock_rename, lock_two_nondirectories, unlock_rename, RenameLockGuard, TwoInodeLockGuard, prepare_create_owner_mode, prepare_symlink_owner, I_DIRTY, I_DIRTY_ALL, I_DIRTY_INODE, I_DIRTY_SYNC, I_DIRTY_TIME, I_NEW, I_FREEING, I_LINKABLE, S_IMMUTABLE, S_APPEND, S_NOATIME, S_SWAPFILE, S_SYNC, S_ATIME, S_MTIME, S_CTIME, S_VERSION, POLL_IN, POLL_OUT, POLL_HUP, POLL_ERR, POLL_PRI, POLL_NVAL, POLL_RDNORM, POLL_WRNORM, POLL_RDHUP};
pub use file_ops::{MoveExtentOutcome, MoveExtentRequest};
pub use fileattr::{FileAttrSource, clear_fileattr_hooks, fileattr_fill_flags, fileattr_fill_xflags, fileattr_get, fileattr_prepare_set, fileattr_set, set_fileattr_hooks};
pub use inode_ops::{InodeOps, DefaultInodeOps, default_inode_ops, default_inode_ops_ref,
                    default_inode_ops_static, mk_mode, CreateCtx};
pub use operation_ref::OperationRef;
pub use xattr::{SimpleXattrs, XattrAccounting, XattrError, XattrSlot};
pub use file_ops::*;
#[cfg(feature = "debug-getdents")]
pub use file_ops::DirDebugBackend;
pub use getattr::{fsid_to_dev, st_dev_for_fsid, generic_fillattr, vfs_getattr, default_perm_for, Kstat, S_IFMT, S_IFSOCK, S_IFLNK, S_IFREG, S_IFBLK, S_IFDIR, S_IFCHR, S_IFIFO};
pub use idmap::{Idmap, IdExtent, IDENTITY};
pub use timespec::Timespec64;
pub use setattr::{setattr_prepare, simple_setattr, may_setattr, chown_ok, chgrp_ok, attr_touch, attr_times_set, check_owner_mappings, notify_change, notify_change_mnt, notify_change_path, notify_change_with_write, apply_kill_priv, setattr_should_drop_suidgid, setattr_should_drop_sgid, inode_newsize_ok, set_rlimit_fsize_hook, clear_rlimit_fsize_hook, RlimitFsizeHook, Iattr, ATTR_MODE, ATTR_UID, ATTR_GID, ATTR_SIZE, ATTR_ATIME, ATTR_MTIME, ATTR_CTIME, ATTR_ATIME_SET, ATTR_MTIME_SET, ATTR_KILL_SUID, ATTR_KILL_SGID, ATTR_FORCE};
pub use mapping::{AddressSpaceOps, SharedFrame};
pub use cachestat::{CachestatCounts, CachestatRange, PageState, CACHESTAT_FIELDS};
pub use errseq::{Errseq, ErrseqVal, MAX_ERRNO};
pub use memory_accounting::{MemoryPageSnapshot, memory_page_snapshot};
pub use types::{FileMode, FileType, Ino, KResult, OpenFlags, PollMask, StatxMask, VfsError};
pub use poll_subs::{next_subscriber_id, special_inode_needs_poll_subs, EpollNotify, PollSubscribers};
pub use fshalt::{FsHaltHook, clear_fs_halt_hook, fs_halt, fs_halt_installed, set_fs_halt_hook};
pub use fstimeout::{clear_fs_timeout_hook, fs_timeout, set_fs_timeout_hook, FsTimeout, FsTimeoutHook};
pub use fsreserve::{ReservedCaller, ReservedCallerHook, clear_reserved_caller_hook, reserved_caller, set_reserved_caller_hook};
#[cfg(not(target_os = "oxide-kernel"))]
pub use quota::take_logged_warnings;
pub use quota::{DquotWarn, DquotWarns, QuotaWarnType, QuotaWarning, clear_quota_warn_hook, deliver_warning, set_quota_warn_hook};
pub use quota::{__dquot_transfer, INVALID_QUOTA_ID, from_kqid, from_kqid_munged, make_kqid, qid_has_mapping, quota_id_map_kind, DQB_INO_COUNT, DQB_INO_HARD, DQB_INO_SOFT, DQB_INO_TIMER, DQB_RTB_COUNT, DQB_RTB_HARD, DQB_RTB_SOFT, DQB_RTB_TIMER, DQB_SPACE, DQB_SPC_HARD, DQB_SPC_SOFT, DQB_SPC_TIMER, DQB_VFS_MASK, DQF_GETINFO_MASK, DQF_ROOT_SQUASH, DQF_SETINFO_MASK, DQF_SYS_FILE, Dquot, DquotLimits, DquotOperations, DquotRef, DquotSet, DquotTransferIds, DquotTransferSlot, DquotUsage, IIF_ALL, IIF_BGRACE, IIF_BWARN, IIF_FLAGS, IIF_IGRACE, IIF_IWARN, IIF_RT_BGRACE, IIF_RTBWARN, InodeDquots, Kqid, MemDqblk, MemDqinfo, QuotaCtlCmd, QuotaCtlCred, QuotaFileStat, QuotaId, QuotaInfo, QuotaLimit, QuotaState, QuotaType, QuotaTypeState, QFMT_SHMEM, QFMT_VFS_OLD, QFMT_VFS_V0, QFMT_VFS_V1, MAXQUOTAS, clear_quota_wait_hooks, dquot_alloc_inode, dquot_charge_usage, dquot_drop, dquot_drop_type, dquot_free_inode, dquot_initialize, dquot_release_usage, dquot_transfer, dquot_transfer_inode, dquot_transfer_owner, dqget, dqput, inode_dquot, quota_check_quotactl_permission, quota_disable_limits, quota_has_sys_resource, quota_ignore_hardlimit, set_quota_sys_resource_hook, clear_quota_sys_resource_hook, quota_enable_limits, quota_getfmt, quota_getinfo, quota_getnextquota, quota_getquota, quota_off, quota_on, quota_setinfo, quota_setquota, quota_setquota_masked, quota_shutdown, quota_suspend_sysfiles, quota_sync, quota_sync_all, quota_sysfile_active, set_quota_wait_hooks};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_d4b;
#[cfg(test)]
mod tests_dircontext;

/// Subsystem-level error per `38`. Kept for the existing skeleton
/// `init` shim; the canonical VFS error is `VfsError` above.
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
