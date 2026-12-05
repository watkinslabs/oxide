// Module manifest: `acl` owns the inode's cached POSIX ACLs and the fetch that
// fills them, `model` owns the concrete inode types/state, `metadata`
// owns field accessors and mutators, `open_counts` owns reader/writer references, `rwsem` owns sleeping exclusion,
// `locking` owns `i_rwsem` helpers,
// `ops` owns the `i_op`/`i_fop` delegators, `builder` owns construction, and
// `helpers`/`flags` own shared utility routines and ABI constants; `file_lock`
// owns the inode-local advisory-lock context; `windows_share`,
// `windows_locks` and `windows_close` own the NT share claims, byte-range
// locks and open count with its deferred deletions; `fileattr_shmem` owns the single
// shmem-backed `i_op->fileattr_{get,set}` body shared by every shmem-backed
// mount (tmpfs and the device filesystem's directory tree).

mod acl;
mod builder;
mod fileattr_shmem;
mod flags;
mod file_lock;
mod windows_share;
mod windows_locks;
mod windows_close;
mod windows_attributes;
mod helpers;
mod hold;
pub use hold::InodeHold;
mod locking;
mod metadata;
mod open_counts;
mod model;
mod ops;
pub(crate) mod rwsem;

pub use acl::{AclCache, AclSlot};
pub use builder::InodeBuilder;
pub use fileattr_shmem::{shmem_fileattr_get, shmem_fileattr_set};
pub use flags::{
    FIEMAP_EXTENT_DATA_ENCRYPTED, FIEMAP_EXTENT_DATA_INLINE, FIEMAP_EXTENT_DELALLOC,
    FIEMAP_EXTENT_ENCODED, FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_MERGED, FIEMAP_EXTENT_NOT_ALIGNED,
    FIEMAP_EXTENT_SHARED, FIEMAP_EXTENT_UNKNOWN, FIEMAP_EXTENT_UNWRITTEN, FS_APPEND_FL,
    FS_CASEFOLD_FL,
    FS_COMPR_FL, FS_COMMON_FL, FS_DAX_FL, FS_IMMUTABLE_FL, FS_NODUMP_FL, FS_NOATIME_FL,
    FS_PROJINHERIT_FL, FS_SECRM_FL, FS_SYNC_FL, FS_VERITY_FL,
    FS_UNRM_FL, I_CLEAR, I_DIRTY, I_DIRTY_ALL, I_DIRTY_DATASYNC, I_DIRTY_INODE, I_DIRTY_PAGES,
    I_DIRTY_SYNC, I_DIRTY_TIME, I_FREEING,
    I_LINKABLE, I_NEW, I_VERSION_INCREMENT, I_VERSION_QUERIED, I_VERSION_QUERIED_SHIFT, I_WILL_FREE,
    FS_XFLAG_APPEND, FS_XFLAG_COMMON, FS_XFLAG_COWEXTSIZE, FS_XFLAG_DAX, FS_XFLAG_EXTSIZE,
    FS_XFLAG_EXTSZINHERIT, FS_XFLAG_IMMUTABLE, FS_XFLAG_NOATIME, FS_XFLAG_NODUMP,
    FS_XFLAG_CASEFOLD, FS_XFLAG_PROJINHERIT, FS_XFLAG_RTINHERIT, FS_XFLAG_SYNC, FS_XFLAG_VERITY,
    FS_XFLAG_CASENONPRESERVING, FS_XFLAG_DIRONLY_MASK, FS_XFLAG_FILESTREAM, FS_XFLAG_HASATTR,
    FS_XFLAG_MISC_MASK, FS_XFLAG_NODEFRAG, FS_XFLAG_NOSYMLINKS, FS_XFLAG_PREALLOC,
    FS_XFLAG_RDONLY_MASK, FS_XFLAG_REALTIME, FS_XFLAG_VALUES_MASK, FS_XFLAGS_MASK,
    POLL_ERR, POLL_HUP, POLL_IN, POLL_MSG, POLL_NVAL, POLL_OUT, POLL_PRI, POLL_RDBAND, POLL_RDNORM, POLL_WRBAND, POLL_WRNORM, POLL_RDHUP, S_APPEND, S_ATIME, S_CASEFOLD,
    S_CTIME, S_PRIVATE, S_DAX, S_DEAD, S_DIRSYNC, S_ENCRYPTED, S_IMMUTABLE, S_MTIME, S_NOATIME, S_SWAPFILE,
    S_SYNC, S_VERITY, S_VERSION, S_NODUMP,
};
pub use file_lock::{
    F_RDLCK, F_UNLCK, F_WRLCK, FileLockContext, FlockKind, FlockTry, RECORD_END_MAX, RecordLock,
    RecordOwner, RecordTry, record_lock_block_on, record_lock_unblock,
};
pub use windows_share::{mapping_claim, WindowsFileShare, WindowsShareContext, DELETE,
    FILE_APPEND_DATA, FILE_EXECUTE, FILE_READ_DATA, FILE_WRITE_DATA, GENERIC_ALL,
    GENERIC_READ, GENERIC_WRITE, SHARE_DELETE, SHARE_READ, SHARE_WRITE};
pub use windows_close::{DeferredUnlink as WindowsDeferredUnlink, WindowsCloseContext};
pub use windows_locks::{lock_range as windows_lock_range, LockCompletion as WindowsLockCompletion, LockGrant as WindowsLockGrant,
    LockRange as WindowsLockRange, WindowsLockContext, STATUS_FILE_LOCK_CONFLICT, STATUS_RANGE_NOT_LOCKED};
pub use windows_attributes::{WindowsFileAttributes, FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_SYSTEM};
pub use helpers::{
    generic_update_time, get_next_ino, inode_inc_iversion, inode_init_owner,
    inode_init_owner_idmap, inode_maybe_inc_iversion, inode_owner_or_capable,
    inode_peek_iversion_raw, inode_query_iversion, inode_set_iversion_raw,
    is_append, is_immutable, is_noatime, is_sync, prepare_create_mode, prepare_create_owner_mode,
    prepare_symlink_owner,
};
pub(crate) use helpers::no_data_op_errno;
pub use locking::{RenameLockGuard, TwoInodeLockGuard, inode_unlock, lock_rename,
    lock_two_nondirectories, unlock_rename};
pub use model::{
    F_ALL_SEALS, F_SEAL_EXEC, F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL,
    F_SEAL_SHRINK, F_SEAL_WRITE, FileAttr, FiemapExtent, Inode, InodeRef,
    OwnerPersist, SealCarrier,
};
pub use rwsem::{clear_inode_rwsem_wait_hooks, set_inode_rwsem_wait_hooks};
