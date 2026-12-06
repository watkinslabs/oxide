// `inode_operations` (Linux `struct inode_operations`) per `16§2` — the
// namespace + metadata vtable hung off a `struct Inode` as `i_op`. The other
// half of the old god-trait split (`i_fop` = [`crate::file_ops::FileOps`]).
//
// Every method takes `&self` (the ops object) AND `inode: &Inode` (the concrete
// inode acted on), so one `Arc<dyn InodeOps>` serves every inode of a backend.
// Default bodies are Linux's "op absent" errno (`Erofs` for a mutating
// namespace op on a read-only/static inode; `Eopnotsupp`/`Einval` for the
// optional query ops), so a backend overrides only what it implements.

extern crate alloc;
use core::any::Any;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::dentry::{Dentry, DentryOps};
use crate::xattr::XattrError;

use crate::idmap::Idmap;
use crate::inode::{FileAttr, FiemapExtent, Inode, S_IMMUTABLE};
use crate::inode::InodeRef;
use crate::getattr::Kstat;
use crate::namei::Cred;
use crate::setattr::Iattr;
use crate::timespec::Timespec64;
use crate::types::{KResult, VfsError};

/// The all-powerful root cred backing [`CreateCtx::root`] — the default-allow
/// identity for internal/path-API creates that carry no caller `Cred`.
static ROOT_CRED: Cred = Cred::root();

/// Creation context threaded into the `i_op` create-family — the Rust analogue
/// of the `struct mnt_idmap *idmap` Linux passes to `->create`/`->mkdir`/
/// `->mknod`/`->symlink`/`->link`/`->rename`, plus the caller `Cred`
/// (fsuid/fsgid + caps) and the `umask` to clear from the requested perm bits.
/// A backend that materialises a new inode stamps its owner from
/// [`fsuid`](Self::fsuid)/[`fsgid`](Self::fsgid) (the caller ids mapped DOWN
/// through the mount idmap, Linux `mapped_fsuid`/`mapped_fsgid`) and its perm
/// bits from `prepare_create_owner_mode`, which applies Linux
/// `vfs_prepare_mode` + `inode_init_owner` once. # C: O(1)
pub struct CreateCtx<'a> {
    /// Per-mount id map (Linux `mnt_idmap`); identity for a non-idmapped mount.
    pub idmap: &'a crate::idmap::Idmap,
    /// Caller credentials (fsuid/fsgid + DAC caps).
    pub cred: &'a Cred,
    /// `current_umask()` — perm bits cleared from a newly created inode's mode.
    pub umask: u16,
}

impl CreateCtx<'_> {
    /// Identity/root context: no idmap, root cred, no umask. Used by internal
    /// resolves and the path-based `FilesystemType` create that carries no
    /// caller creds. # C: O(1)
    pub fn root() -> CreateCtx<'static> {
        CreateCtx { idmap: &crate::idmap::IDENTITY, cred: &ROOT_CRED, umask: 0 }
    }
    /// fs `i_uid` for a new inode: caller fsuid mapped DOWN through the mount
    /// idmap (Linux `mapped_fsuid`). # C: O(extents)
    pub fn fsuid(&self) -> u32 { self.idmap.map_in_uid(self.cred.uid) }
    /// fs `i_gid` for a new inode: caller fsgid mapped DOWN. # C: O(extents)
    pub fn fsgid(&self) -> u32 { self.idmap.map_in_gid(self.cred.gid) }
    /// Requested perm bits with the umask cleared. Prefer
    /// `prepare_create_owner_mode` for new inode creation so SGID inheritance
    /// and allowed-mode masks are handled with the umask.
    /// # C: O(1)
    pub fn apply_umask(&self, mode: u32) -> u32 { mode & !(self.umask as u32) }
}

/// `inode_operations` — the inode's `i_op` namespace/metadata vtable.
pub trait InodeOps: Send + Sync {
    /// `address_space_operations->swap_activate`: return the filesystem's
    /// pinned direct backing for a regular swap file. The erased return keeps
    /// VFS independent of the block layer; the PMM owns the shared backing
    /// ABI and the syscall adapter downcasts it there. # C: O(extents)
    fn swapfile_backing(&self, _inode: &InodeRef)
        -> KResult<Option<Arc<dyn Any + Send + Sync>>> { Ok(None) }

    /// `i_op->lookup` — resolve `name` within this directory inode. Default
    /// `Enotdir` (a non-directory has no `lookup`). # C: backend-dependent
    fn lookup(&self, _inode: &Inode, _name: &str) -> KResult<crate::InodeHold> {
        Err(VfsError::Enotdir)
    }

    /// Filesystem-owned case-insensitive lookup preserving the stored spelling. # C: backend-dependent
    fn lookup_casefold(&self, _inode: &Inode, _name: &str) -> KResult<crate::InodeHold> {
        Err(VfsError::Enosys)
    }

    /// `dentry_operations` this directory hands to a child dentry the dcache is
    /// about to cache (Linux `d_splice_alias_ops` / `d_set_d_op` at the tail of
    /// `->lookup`). `None` ⇒ the child inherits the parent's vector, which is
    /// how a whole subtree acquires one vector from its root. A fs whose cached
    /// children can go stale — a per-pid `/proc` entry whose task may `setuid()`
    /// or exit — MUST answer here, or the dcache serves the first lookup's inode
    /// forever. # C: O(1)
    fn child_d_op(&self, _inode: &Inode, _name: &str) -> Option<&'static DentryOps> { None }

    /// Whether a failed lookup may be published as a negative dentry for this
    /// parent/name. Dynamic filesystems must opt in only when their dentry
    /// revalidation hook can validate an absent name and invalidate it when
    /// the name appears (Linux kernfs does this for negative dentries). # C: O(1)
    fn negative_dentry_ok(&self, _inode: &Inode, _name: &str) -> bool { false }

    /// Has this directory no children (`simple_empty`)? The casefold attribute
    /// may only be turned on or off while it is empty, because every name
    /// already inside was hashed by the rule that is changing. A backend that
    /// cannot answer reports empty, which is what a non-directory is.
    /// # C: backend-dependent
    fn dir_is_empty(&self, _inode: &Inode) -> bool { true }

    /// Whether this inode can trigger `automount`. # C: O(1)
    fn is_automount(&self, _inode: &Inode) -> bool { false }

    /// `d_automount` equivalent for an inode resolved as a mount trigger.
    /// Returns true when it attached a mount on `dentry`. # C: backend-dependent
    fn automount(&self, _inode: &Inode, _dentry: &Arc<Dentry>, _parent_mnt: u64) -> KResult<bool> {
        Ok(false)
    }

    /// `i_op->create` — create a regular child `name` (`mode` = full umode_t).
    /// `ctx` carries the mount idmap + caller cred + umask for owner/mode.
    /// Default `Eperm`: A filesystem with no such slot answers `EPERM`, not `EROFS`: `EROFS` is the read-only-MOUNT verdict, decided a layer up. # C: backend-dependent
    fn create(&self, _inode: &Inode, _name: &str, _mode: u32, _ctx: &CreateCtx) -> KResult<crate::InodeHold> {
        Err(VfsError::Eperm)
    }

    /// `i_op->create` after the VFS has already resolved the negative dentry
    /// and holds the parent directory exclusive. Linux passes that proof to
    /// the filesystem callback; backends that need a direct, unlocked helper
    /// keep using `create` with their own existence check.
    fn create_unchecked(&self, inode: &Inode, name: &str, mode: u32, ctx: &CreateCtx) -> KResult<crate::InodeHold> {
        self.create(inode, name, mode, ctx)
    }

    /// `i_op->mkdir` — create a child directory `name`. `ctx` carries the mount
    /// idmap + caller cred + umask. Default `Eperm` (see `create`).
    /// # C: backend-dependent
    fn mkdir(&self, _inode: &Inode, _name: &str, _mode: u32, _ctx: &CreateCtx) -> KResult<crate::InodeHold> {
        Err(VfsError::Eperm)
    }

    /// `i_op->mkdir` after the VFS has resolved the negative final dentry and
    /// holds the parent directory exclusive. Direct backend helpers keep
    /// using `mkdir`, which retains their own existence check.
    fn mkdir_unchecked(&self, inode: &Inode, name: &str, mode: u32, ctx: &CreateCtx) -> KResult<crate::InodeHold> {
        self.mkdir(inode, name, mode, ctx)
    }

    /// `i_op->rmdir` — remove the empty child directory `name`. Default `Eperm`
    /// (see `create`). # C: backend-dependent
    fn rmdir(&self, _inode: &Inode, _name: &str) -> KResult<()> { Err(VfsError::Eperm) }
    /// `rmdir` while an internal filesystem operation has selected a Linux
    /// credential override. Backends that enforce access in the operation
    /// itself override this hook; the default preserves legacy backends whose
    /// caller checks are performed by VFS before dispatch.
    fn rmdir_with_ctx(&self, inode: &Inode, name: &str, _ctx: &CreateCtx) -> KResult<()> {
        self.rmdir(inode, name)
    }
    /// `i_op->rmdir` with the already-resolved victim inode. Backends whose
    /// object lifetime depends on the victim override this; others retain the
    /// existing name-only operation. # C: backend-dependent
    fn rmdir_with_victim(&self, inode: &Inode, name: &str, _victim: &InodeRef) -> KResult<()> {
        self.rmdir(inode, name)
    }

    /// `i_op->mknod` — create a device/FIFO/socket child. `mode` carries the
    /// `S_IF*` + perm bits, `rdev` the packed `dev_t`. `ctx` carries the mount
    /// idmap + caller cred + umask. Default `Eperm` (see `create`).
    /// # C: backend-dependent
    fn mknod(&self, _inode: &Inode, _name: &str, _mode: u16, _rdev: u32, _ctx: &CreateCtx) -> KResult<()> {
        Err(VfsError::Eperm)
    }

    /// `mknod` after the VFS has resolved the negative final dentry and holds
    /// the parent directory exclusive. Linux passes that proof to the
    /// filesystem instead of re-walking the name under the lock.
    fn mknod_unchecked(&self, inode: &Inode, name: &str, mode: u16, rdev: u32, ctx: &CreateCtx) -> KResult<()> {
        self.mknod(inode, name, mode, rdev, ctx)
    }

    /// `i_op->symlink` — create a symlink child `name` with body `target`.
    /// `ctx` carries the mount idmap + caller cred (symlinks ignore umask).
    /// Default `Eperm` (see `create`). # C: backend-dependent
    fn symlink(&self, _inode: &Inode, _name: &str, _target: &[u8], _ctx: &CreateCtx) -> KResult<()> {
        Err(VfsError::Eperm)
    }

    /// `symlink` after the VFS has resolved the negative final dentry and
    /// holds the parent directory exclusive. Direct backend callers retain
    /// the checked `symlink` entry point.
    fn symlink_unchecked(&self, inode: &Inode, name: &str, target: &[u8], ctx: &CreateCtx) -> KResult<()> {
        self.symlink(inode, name, target, ctx)
    }

    /// `i_op->link` — hard-link `target` into this directory as `name`. `ctx`
    /// carries the caller cred (the linked inode keeps its own owner). Default
    /// `Eperm` (see `create`). # C: backend-dependent
    fn link(&self, _inode: &Inode, _target: &InodeRef, _name: &str, _ctx: &CreateCtx) -> KResult<()> {
        Err(VfsError::Eperm)
    }

    /// `i_op->unlink` — remove the child file `name`. Default `Eperm`
    /// (see `create`). # C: backend-dependent
    fn unlink(&self, _inode: &Inode, _name: &str) -> KResult<()> { Err(VfsError::Eperm) }
    /// `unlink` with the credential selected for an internal operation.
    fn unlink_with_ctx(&self, inode: &Inode, name: &str, _ctx: &CreateCtx) -> KResult<()> {
        self.unlink(inode, name)
    }
    /// `i_op->unlink` with the already-resolved victim inode. # C: backend-dependent
    fn unlink_with_victim(&self, inode: &Inode, name: &str, _victim: &InodeRef) -> KResult<()> {
        self.unlink(inode, name)
    }

    /// `i_op->rename` — rename/exchange/whiteout `old_name` (in this dir) with
    /// `new_name` in `new_dir`. `flags` is Linux `RENAME_*`; `ctx` carries the
    /// mount idmap + caller cred (Linux `->rename(struct mnt_idmap *, ...)`).
    /// Default `Eperm`: `vfs_rename` answers a filesystem with no `->rename`
    /// slot with `-EPERM`, not `-EROFS` (EROFS is the read-only-MOUNT verdict
    /// and is decided a layer up, in `mnt_want_write`).
    /// # C: backend-dependent
    fn rename(&self, _inode: &Inode, _old_name: &str, _new_dir: &Inode, _new_name: &str, _flags: u32, _ctx: &CreateCtx)
        -> KResult<()> { Err(VfsError::Eperm) }

    /// `i_op->tmpfile` (Linux `->tmpfile(mnt_idmap, dir, file, mode)`) —
    /// `open(O_TMPFILE)`: materialise an UNLINKED regular inode in this directory
    /// inode's filesystem (`i_nlink == 0`, no directory entry) that a later
    /// `linkat(AT_EMPTY_PATH)` can give a name. `mode` is the full umode_t; `ctx`
    /// supplies the mount idmap + caller cred + umask for owner/mode (exactly the
    /// create-family contract). The default is `Eopnotsupp` — the errno
    /// `do_tmpfile` reports for a filesystem without the op — so a backend
    /// compiles unchanged until it overrides. Acts on the parent dir-inode,
    /// takes the idmap, and stamps the caller owner.
    /// # C: backend-dependent
    fn tmpfile(&self, _inode: &Inode, _mode: u32, _ctx: &CreateCtx) -> KResult<crate::InodeHold> {
        Err(VfsError::Eopnotsupp)
    }

    /// `i_op->get_link`/`readlink` — symlink target bytes. Default `Einval`
    /// (Linux readlink on a non-symlink). The inline `i_link` fast path is
    /// consulted by [`Inode::get_link`] BEFORE this. # C: O(target_len)
    fn readlink(&self, _inode: &Inode) -> KResult<Vec<u8>> { Err(VfsError::Einval) }

    /// `i_op->get_link` — the link-FOLLOW entry
    /// the path walk uses. Returns either the symlink BODY to splice as a path
    /// (`LinkTarget::Path`), or a MAGIC-link JUMP target the walk resets its
    /// current `(mnt,dentry,inode)` to (`LinkTarget::Jump`, Linux
    /// `nd_jump_link`). The default delegates to [`readlink`](Self::readlink) —
    /// every ordinary / inline symlink is a `Path` — so only a magic inode
    /// (`/proc/<pid>/fd/<n>`) overrides this to return `Jump`, keeping the
    /// no-magic-link walk byte-for-byte unchanged. # C: O(target_len)
    fn get_link(&self, inode: &Inode) -> KResult<crate::namei::LinkTarget> {
        Ok(crate::namei::LinkTarget::Path(self.readlink(inode)?))
    }

    /// `i_op->getattr` — assemble the stat/statx `Kstat`. Default
    /// `generic_fillattr` over the concrete inode fields + mount idmap.
    ///
    /// `sb` pins this inode's owning superblock through VFS post-processing.
    /// `request_mask` is the statx mask the caller asked for and `query_flags`
    /// carries the sync-type selector. Both are part of the backend contract,
    /// not decoration: the request-gated `STATX_*` fields cost real work (an
    /// extra device query, a round trip) and must only be produced when asked
    /// for, and the sync-type selector is the only way a network-backed
    /// filesystem can be told to answer from cache. Omitting them from this
    /// signature made every such field unimplementable and silently discarded
    /// the sync-type selector after validating it. # C: O(1)
    fn getattr(&self, inode: &Inode, idmap: &Idmap, sb: Option<&crate::superblock::SuperBlock>, request_mask: u32, query_flags: u32) -> Kstat {
        let _ = (request_mask, query_flags);
        crate::getattr::generic_fillattr_with_super(inode, idmap, sb)
    }

    /// Filesystem-specific relaxation for non-owner timestamp updates, the
    /// Linux `->setattr` option hook used by exFAT/FAT `allow_utime=`. The
    /// default keeps the VFS owner/CAP_FOWNER rule unchanged. # C: O(1)
    fn allow_set_time(&self, _inode: &Inode, _idmap: &Idmap, _cred: &Cred) -> bool { false }

    /// `i_op->setattr` — apply a prepared `Iattr`. Default `simple_setattr`
    /// writes the inode's own metadata fields. POSIX-ACL filesystems perform
    /// their ACL rewrite in their filesystem-owned setattr path. # C: O(1)
    fn setattr(&self, inode: &Inode, idmap: &Idmap, ia: &Iattr) -> KResult<()> {
        crate::setattr::simple_setattr(inode, idmap, ia)
    }

    /// `i_op->update_time` (Linux `->update_time(inode, now, flags)`) — apply the
    /// VFS timestamp-update policy: write the atime/mtime/ctime selected by
    /// `flags` (`S_ATIME`/`S_MTIME`/`S_CTIME`) to `now`, and on `S_VERSION`
    /// lazily bump `i_version`. Default `generic_update_time` over the concrete
    /// inode fields; a backend overrides only to journal the change (ext4). The
    /// caller supplies `now` (the vfs crate is clock-free / `no_std`).
    /// # C: O(1)
    fn update_time(&self, inode: &Inode, now: Timespec64, flags: u32) -> KResult<()> {
        crate::inode::generic_update_time(inode, now, flags)
    }

    /// `i_op->sync_lazytime` — persist the timestamps a `lazytime` mount has
    /// been holding in memory, WITHOUT changing them. Runs at every point that
    /// forces a deferred stamp out: `fsync`/`fdatasync`, `sync`/`syncfs`,
    /// eviction of a still-linked inode, unmount, an unrelated metadata change,
    /// and the expiry interval.
    ///
    /// The default is [`Self::update_time`] with an EMPTY `S_*` selection: no
    /// field moves, so a backend that writes through on `update_time` (ext4)
    /// flushes the current in-core times, and one with nothing to persist does
    /// nothing. `now` is therefore unread; the inode's own ctime is passed so a
    /// backend that ignores the selection cannot invent a future stamp.
    /// # C: backend-dependent
    fn sync_lazytime(&self, inode: &Inode) -> KResult<()> {
        let keep = inode.ctime().unwrap_or(Timespec64::ZERO);
        self.update_time(inode, keep, 0)
    }

    /// `i_op->permission` — DAC check for `mask` (`MAY_*`). Default the immutable
    /// write-deny then `generic_permission`. # C: O(ngroups)
    fn permission(&self, idmap: &Idmap, inode: &Inode, mask: u32, cred: &Cred) -> KResult<()> {
        // Linux `inode_permission`: no writer to an immutable file, not even
        // CAP_DAC_OVERRIDE — checked before the DAC class check.
        if mask & crate::namei::MAY_WRITE != 0 && inode.i_flags() & S_IMMUTABLE != 0 {
            return Err(VfsError::Eperm);
        }
        crate::generic_permission_idmapped(idmap, inode, mask, cred)
    }

    /// `f_op->fallocate` — apply `mode` (a `FALLOC_FL_*` combination already
    /// vetted by `vfs_fallocate`) over `[offset, offset+len)`. The RAW mode is
    /// handed down, exactly as Linux does, because only the filesystem knows
    /// which of COLLAPSE/INSERT/ZERO/UNSHARE/WRITE_ZEROES it can serve, and
    /// because its `RLIMIT_FSIZE` (`inode_newsize_ok`) policy differs per
    /// backend — shmem checks it even under `KEEP_SIZE`, ext4 only when the
    /// range grows the file. Default `Eopnotsupp` is Linux's answer for an
    /// absent `f_op->fallocate`. # C: backend-dependent
    fn fallocate(&self, _inode: &Inode, _mode: u32, _offset: u64, _len: u64)
        -> KResult<()> { Err(VfsError::Eopnotsupp) }

    /// `i_op->truncate` — set the file length to `len`. Default `Erofs`
    /// (pseudo/static inodes). # C: backend-dependent
    fn truncate(&self, _inode: &Inode, _len: u64) -> KResult<()> { Err(VfsError::Erofs) }

    /// `i_op->fiemap` — report physical extents over `[start, start+len)` via
    /// `emit` (returns `false` to stop). Default `Eopnotsupp`. # C: O(extents)
    fn fiemap(&self, _inode: &Inode, _start: u64, _len: u64,
              _emit: &mut dyn FnMut(FiemapExtent) -> bool) -> KResult<()> {
        Err(VfsError::Eopnotsupp)
    }

    /// `bmap` — logical block → physical device block (`FIBMAP`). `0` = hole.
    /// Default `Einval`. # C: O(1) amortized
    fn bmap(&self, _inode: &Inode, _block: u64) -> KResult<u64> { Err(VfsError::Einval) }

    /// `i_op->fileattr_get` — `FS_IOC_GETFLAGS`/`FS_IOC_FSGETXATTR` view. Default
    /// `Enotty` for absent ioctl support. # C: O(1)
    fn fileattr_get(&self, _inode: &Inode) -> KResult<FileAttr> { Err(VfsError::Enotty) }

    /// Return the fs-verity algorithm and file digest, or `None` when this
    /// inode is not fs-verity protected. # C: backend-dependent
    fn verity_digest(&self, _inode: &Inode) -> KResult<Option<(u8, Vec<u8>)>> { Ok(None) }

    /// `i_op->fileattr_set` — apply a `chattr` flag change. Default `Enotty`
    /// for absent ioctl support.
    /// # C: O(1)
    fn fileattr_set(&self, _inode: &Inode, _fa: &FileAttr) -> KResult<()> {
        Err(VfsError::Enotty)
    }

    /// `i_op->getxattr` — value bytes for `name`. Default routes to the inode's
    /// own [`crate::xattr::SimpleXattrs`] store (`i_xattrs`); a backend with no
    /// store reports [`XattrError::NotSup`]. # C: O(log N_xattr)
    fn getxattr(&self, inode: &Inode, name: &str) -> Result<Vec<u8>, XattrError> {
        match inode.simple_xattrs() {
            Some(x) => x.get(name).ok_or(XattrError::NotFound),
            None => Err(XattrError::NotSup),
        }
    }
    /// Read an xattr under an internal operation credential.
    fn getxattr_with_ctx(&self, inode: &Inode, name: &str, _ctx: &CreateCtx)
        -> Result<Vec<u8>, XattrError> { self.getxattr(inode, name) }

    /// Persist an ACL and its associated mode through the filesystem owner.
    /// Backends opt in explicitly; generic xattr support does not imply ACL support.
    fn set_acl(&self, _inode: &Inode, _ty: crate::posix_acl::AclType,
        _acl: Option<Vec<crate::posix_acl::AclEntry>>, _ctx: &CreateCtx<'_>) -> KResult<()> {
        Err(VfsError::Eopnotsupp)
    }

    /// `i_op->get_inode_acl` — the POSIX ACL of `ty` as entries, or `None` when
    /// this object carries none.
    ///
    /// Default reads the attribute through THIS vtable's own `getxattr` and
    /// decodes the interchange form, which is what a filesystem with an on-disk
    /// record of its own already converts to at that boundary. An empty entry
    /// list is no ACL, not an empty one. A backend with no xattr store reports
    /// no ACL rather than an error: an object that cannot carry one has none.
    ///
    /// A stored value that will not decode is REPORTED, not ignored — falling
    /// back to the mode bits would answer a permission question with a rule the
    /// object does not carry. # C: O(N_entries) uncached
    fn get_inode_acl(&self, inode: &Inode, ty: crate::posix_acl::AclType)
        -> KResult<Option<Vec<crate::posix_acl::AclEntry>>> {
        let value = match self.getxattr(inode, ty.xattr_name()) {
            Ok(v) => v,
            Err(XattrError::NotFound) | Err(XattrError::NotSup) => return Ok(None),
            Err(XattrError::Exists) => return Err(VfsError::Eexist),
            Err(XattrError::Fs(e)) => return Err(e),
        };
        match crate::posix_acl::from_xattr(&value) {
            Ok(e) if e.is_empty() => Ok(None),
            Ok(e) => Ok(Some(e)),
            Err(syscall::errno::Errno::Eopnotsupp) => Err(VfsError::Eopnotsupp),
            Err(_) => Err(VfsError::Einval),
        }
    }

    /// `i_op->setxattr` — store `name`→`value` honouring `create`/`replace`
    /// (XATTR_CREATE/XATTR_REPLACE) atomically. Default routes to `i_xattrs`.
    /// # C: O(log N_xattr)
    fn setxattr(&self, inode: &Inode, name: &str, value: Vec<u8>, create: bool, replace: bool)
        -> Result<(), XattrError> {
        inode.xattr_slot().set(name, value, create, replace)
    }
    /// Set an xattr under an internal operation credential.
    fn setxattr_with_ctx(&self, inode: &Inode, name: &str, value: Vec<u8>, create: bool,
                         replace: bool, _ctx: &CreateCtx) -> Result<(), XattrError> {
        self.setxattr(inode, name, value, create, replace)
    }

    /// `i_op->removexattr` — drop `name`. Default routes to `i_xattrs`.
    /// # C: O(log N_xattr)
    fn removexattr(&self, inode: &Inode, name: &str) -> Result<(), XattrError> {
        inode.xattr_slot().remove(name)
    }
    /// Remove an xattr under an internal operation credential.
    fn removexattr_with_ctx(&self, inode: &Inode, name: &str, _ctx: &CreateCtx)
        -> Result<(), XattrError> { self.removexattr(inode, name) }

    /// `i_op->listxattr` — the stored attribute names. Default routes to
    /// `i_xattrs`; a backend with no store reports [`XattrError::NotSup`].
    /// # C: O(N_xattr)
    fn listxattr(&self, inode: &Inode) -> Result<Vec<String>, XattrError> {
        match inode.simple_xattrs() {
            Some(x) => Ok(x.list_names()),
            None => Err(XattrError::NotSup),
        }
    }
    /// List xattrs under an internal operation credential.
    fn listxattr_with_ctx(&self, inode: &Inode, _ctx: &CreateCtx)
        -> Result<Vec<String>, XattrError> { self.listxattr(inode) }
}

/// The "generic" default `i_op`: every method takes its trait default
/// (`generic_fillattr`/`simple_setattr`/`generic_permission` for the metadata
/// ops, `Erofs`/`Eopnotsupp` for the mutating/optional ones). Bound on inodes
/// with no backend namespace ops (anon/static/special nodes). # C: O(1)
pub struct DefaultInodeOps;
impl InodeOps for DefaultInodeOps {}

static DEFAULT_INODE_OPS: DefaultInodeOps = DefaultInodeOps;

/// Immortal default table for static operation references. # C: O(1)
pub fn default_inode_ops_ref() -> crate::OperationRef<dyn InodeOps> {
    crate::OperationRef::static_ref(&DEFAULT_INODE_OPS)
}

/// Immortal default table as a direct reference. # C: O(1)
pub fn default_inode_ops_static() -> &'static dyn InodeOps { &DEFAULT_INODE_OPS }

/// Dynamically owned default vtable for compatibility with dynamic-table APIs.
/// Prefer [`default_inode_ops_ref`] on inode construction paths. # C: O(1)
pub fn default_inode_ops() -> Arc<dyn InodeOps> { Arc::new(DefaultInodeOps) }

/// Convenience: a `umode_t` from a [`crate::types::FileType`] + perm bits, the
/// shape every `make_*_inode` constructor stamps into `i_mode`. # C: O(1)
pub fn mk_mode(ft: crate::types::FileType, perm: u16) -> u32 {
    (ft.to_ifmt() as u32) | (perm as u32 & 0o7777)
}
