extern crate alloc;

use alloc::sync::Arc;
use core::any::Any;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

use crate::file_ops::FileOps;
use crate::inode_ops::InodeOps;
use crate::mapping::AddressSpaceOps;
use crate::poll_subs::PollSubscribers;
use crate::superblock::SuperBlock;
use crate::timespec::Timespec64;
use crate::types::{FileType, KResult, Umode, S_IFMT};

use super::flags::{I_CTIME_QUERIED, I_FREEING, I_WILL_FREE};
use super::model::{Inode, SealCarrier};

/// `i_security` value meaning no label has been resolved yet. No SID is zero,
/// so the sentinel cannot collide with a real label.
pub const SECURITY_SID_UNSET: u32 = 0;

/// Read a `(sec, nsec)` inode-time field pair. Linux's fields are plain and
/// read unlocked, so the pair is not observed atomically there either; Relaxed
/// matches that contract exactly. # C: O(1)
fn load_ts(sec: &AtomicI64, nsec: &AtomicU32) -> Timespec64 {
    Timespec64 { sec: sec.load(Ordering::Relaxed), nsec: nsec.load(Ordering::Relaxed) & !I_CTIME_QUERIED }
}

/// Write a `(sec, nsec)` inode-time field pair. See [`load_ts`]. # C: O(1)
fn store_ts(sec: &AtomicI64, nsec: &AtomicU32, t: Timespec64) {
    sec.store(t.sec, Ordering::Relaxed);
    nsec.store(t.nsec, Ordering::Relaxed);
}

fn store_ctime(sec: &AtomicI64, nsec: &AtomicU32, t: Timespec64) {
    let mut old = nsec.load(Ordering::Acquire);
    loop {
        match nsec.compare_exchange_weak(old, t.nsec, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => { sec.store(t.sec, Ordering::Relaxed); return; }
            Err(actual) if actual == (old | I_CTIME_QUERIED) => old = actual,
            Err(_) => return,
        }
    }
}

/// oxide-internal `i_flags` bit: a shared-across-namespaces public device node
/// whose owner/mode is held at its universal-access as-created value (see
/// [`Inode::mark_public_device`]). High bit to avoid the Linux `S_*` runtime
/// flags in the low range.
const I_PUBLIC_DEV: u32 = 1 << 28;

impl Inode {
    /// Attach event bits from one inode-scoped fsnotify mark. # C: O(bits)
    pub fn fsnotify_mask_add(&self, mut mask: u32) {
        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            self.i_fsnotify_mask_counts[bit].fetch_add(1, Ordering::AcqRel);
            mask &= mask - 1;
        }
    }

    /// Detach event bits from one inode-scoped fsnotify mark. # C: O(bits)
    pub fn fsnotify_mask_remove(&self, mut mask: u32) {
        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            let old = self.i_fsnotify_mask_counts[bit].fetch_sub(1, Ordering::AcqRel);
            hal::kassert!(old != 0, "fsnotify inode mask counter underflow");
            mask &= mask - 1;
        }
    }

    /// Whether an inode-scoped mark carries every requested bit. # C: O(bits)
    pub fn fsnotify_has_mask(&self, mut mask: u32) -> bool {
        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            if self.i_fsnotify_mask_counts[bit].load(Ordering::Acquire) == 0 { return false; }
            mask &= mask - 1;
        }
        true
    }

    /// Canonical inode-owned advisory-lock context (`inode->i_flctx`). # C: O(1)
    pub fn file_lock_context(&self) -> &super::file_lock::FileLockContext { &self.i_flctx }

    /// Canonical inode-owned Windows open/share state. # C: O(1)
    pub fn windows_share_context(&self) -> &super::windows_share::WindowsShareContext { &self.i_windows_share }
    /// NT open count of this inode and its deferred deletions. # C: O(1)
    pub fn windows_close_context(&self) -> &super::windows_close::WindowsCloseContext { &self.i_windows_close }
    /// Read the inode-owned Windows file attributes. # C: O(1)
    pub fn windows_attributes(&self) -> super::windows_attributes::WindowsFileAttributes {
        super::windows_attributes::WindowsFileAttributes::from_raw(
            self.i_windows_attributes.load(Ordering::Acquire),
            self.file_type() == FileType::Directory,
        ).unwrap_or_else(|| super::windows_attributes::WindowsFileAttributes::initial(
            self.file_type() == FileType::Directory, self.perm().unwrap_or(0) & 0o222 == 0))
    }
    /// Replace the inode-owned Windows file attributes after NT validation. # C: O(1)
    pub fn set_windows_attributes(&self, value: super::windows_attributes::WindowsFileAttributes) {
        self.i_windows_attributes.store(value.raw(), Ordering::Release);
    }
    /// Read the NT reparse tag attached to this inode, or zero when absent. # C: O(1)
    pub fn reparse_tag(&self) -> u32 { self.i_reparse_tag.load(Ordering::Acquire) }
    /// Replace the NT reparse tag attached to this inode. # C: O(1)
    pub fn set_reparse_tag(&self, tag: u32) { self.i_reparse_tag.store(tag, Ordering::Release); }
    /// Read the raw NT reparse control buffer attached to this inode. # C: O(bytes)
    pub fn reparse_data(&self) -> alloc::vec::Vec<u8> { self.i_reparse_data.lock().clone() }
    /// Replace the raw NT reparse control buffer attached to this inode. # C: O(bytes)
    pub fn set_reparse_data(&self, data: alloc::vec::Vec<u8>) { *self.i_reparse_data.lock() = data; }
    /// Ask the owning filesystem whether this directory has live children. # C: backend
    pub fn directory_is_empty(&self) -> bool { self.i_op.dir_is_empty(self) }

    /// `inode->i_ino`. # C: O(1)
    pub fn ino(&self) -> crate::types::Ino { self.i_ino }
    /// `i_mode` umode_t view (`S_IFMT` | perm). # C: O(1)
    pub fn i_mode(&self) -> Umode { (self.i_mode.load(Ordering::Relaxed) & 0xFFFF) as Umode }
    /// File-type tag, derived from `i_mode & S_IFMT`. # C: O(1)
    pub fn file_type(&self) -> FileType { FileType::from_ifmt(self.i_mode()) }
    /// Permission bits. # C: O(1)
    pub fn perm(&self) -> Option<u16> { Some(self.i_mode() & 0o7777) }
    /// `i_size`. # C: O(1)
    pub fn size(&self) -> u64 { self.i_size.load(Ordering::Relaxed) }
    /// `__i_nlink`. # C: O(1)
    pub fn nlink(&self) -> u32 { self.i_nlink.load(Ordering::Relaxed) }
    /// `i_uid`. # C: O(1)
    pub fn uid(&self) -> Option<u32> { Some(self.i_uid.load(Ordering::Relaxed)) }
    /// `i_gid`. # C: O(1)
    pub fn gid(&self) -> Option<u32> { Some(self.i_gid.load(Ordering::Relaxed)) }
    /// `i_projid`. # C: O(1)
    pub fn projid(&self) -> u32 { self.i_projid.load(Ordering::Relaxed) }
    /// `inode_get_atime` — the `i_atime_sec` /
    /// `i_atime_nsec` pair as one [`Timespec64`]. # C: O(1)
    pub fn atime(&self) -> Option<Timespec64> { Some(load_ts(&self.i_atime_sec, &self.i_atime_nsec)) }
    /// `inode_get_mtime`. # C: O(1)
    pub fn mtime(&self) -> Option<Timespec64> { Some(load_ts(&self.i_mtime_sec, &self.i_mtime_nsec)) }
    /// `inode_get_ctime`. # C: O(1)
    pub fn ctime(&self) -> Option<Timespec64> { Some(load_ts(&self.i_ctime_sec, &self.i_ctime_nsec)) }
    /// True after userspace queried this multigrain inode's mtime or ctime.
    /// # C: O(1)
    pub fn cmtime_queried(&self) -> bool {
        self.i_ctime_nsec.load(Ordering::Acquire) & I_CTIME_QUERIED != 0
    }
    /// Snapshot mtime/ctime and latch the multigrain query bit. # C: O(1)
    pub fn query_cmtime(&self) -> (Timespec64, Timespec64) {
        let mtime = self.mtime().unwrap_or_default();
        let nsec = self.i_ctime_nsec.fetch_or(I_CTIME_QUERIED, Ordering::AcqRel);
        let ctime = Timespec64 { sec: self.i_ctime_sec.load(Ordering::Relaxed), nsec: nsec & !I_CTIME_QUERIED };
        (mtime, ctime)
    }
    /// Creation time, or `None` on a backend that stores none. # C: O(1)
    pub fn btime(&self) -> Option<Timespec64> { self.i_btime }
    /// `i_flags` (`S_*`). # C: O(1)
    pub fn i_flags(&self) -> u32 { self.i_flags.load(Ordering::Relaxed) }
    /// Mark this inode a kernel-provided PUBLIC device node (/dev/null, /dev/zero,
    /// /dev/full, /dev/random, /dev/urandom). oxide backs each of these with ONE
    /// shared inode across every mount namespace (Linux gives each private `/dev`
    /// its own copy). systemd resets device-node ownership per session/service via
    /// `fchownat(fd,"",AT_EMPTY_PATH)`; on the shared node the LAST chown would
    /// strip world-access and lock out every other process (the greeter, whose uid
    /// != the last chowner, then fails glib's "open /dev/null to remap fd" with
    /// EACCES). `notify_change` keeps these nodes at their as-created world-rw
    /// mode + root owner — the universal-access invariant they always hold on
    /// Linux. # C: O(1)
    pub fn mark_public_device(&self) { self.i_flags.fetch_or(I_PUBLIC_DEV, Ordering::Relaxed); }
    /// True iff [`mark_public_device`] was set. # C: O(1)
    pub fn is_public_device(&self) -> bool { self.i_flags.load(Ordering::Relaxed) & I_PUBLIC_DEV != 0 }
    /// Mark this an `anon_inode_getfd` inode (`S_ANON_INODE`). Set by
    /// [`crate::dcache::d_alloc_pseudo`] for the shared anon-inode `d_op`, so
    /// exactly the fds Linux's `alloc_anon_inode` produces carry it. # C: O(1)
    pub fn mark_anon_file(&self) { self.i_flags.fetch_or(super::flags::S_ANON_INODE, Ordering::Relaxed); }
    /// `IS_ANON_FILE(inode)`. # C: O(1)
    pub fn is_anon_file(&self) -> bool {
        self.i_flags.load(Ordering::Relaxed) & super::flags::S_ANON_INODE != 0
    }
    /// Take swap ownership of this inode's block map (`S_SWAPFILE`). Exactly one
    /// activation may hold it: a second `swapon` of the same file loses the
    /// exchange and is told `EBUSY`, and every operation that would move the
    /// file's blocks is refused with `ETXTBSY` while the flag stands. Setting it
    /// is the ONLY thing that makes an inode a live swapfile — no filesystem
    /// keeps a private copy of that fact. # C: O(1)
    pub fn claim_swapfile(&self) -> Result<(), crate::VfsError> {
        let mut cur = self.i_flags.load(Ordering::Acquire);
        loop {
            if cur & super::flags::S_SWAPFILE != 0 { return Err(crate::VfsError::Ebusy); }
            match self.i_flags.compare_exchange_weak(
                cur, cur | super::flags::S_SWAPFILE, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_)  => return Ok(()),
                Err(seen) => cur = seen,
            }
        }
    }
    /// Release swap ownership taken by [`Inode::claim_swapfile`]. # C: O(1)
    pub fn release_swapfile(&self) {
        self.i_flags.fetch_and(!super::flags::S_SWAPFILE, Ordering::AcqRel);
    }
    /// `IS_SWAPFILE(inode)`. # C: O(1)
    pub fn is_swapfile(&self) -> bool {
        self.i_flags.load(Ordering::Acquire) & super::flags::S_SWAPFILE != 0
    }
    /// `i_rdev` packed `dev_t`. # C: O(1)
    pub fn rdev(&self) -> u32 { self.i_rdev }
    /// `i_generation`. # C: O(1)
    pub fn i_generation(&self) -> u32 { self.i_generation }
    /// `i_sb` — owning superblock (if still live). # C: O(1)
    pub fn i_sb(&self) -> Option<Arc<SuperBlock>> { self.i_sb.read().upgrade() }
    /// `inode->i_security` — the cached MAC label, or `None` before the label
    /// owner has resolved one. # C: O(1)
    pub fn security_sid(&self) -> Option<u32> {
        match self.i_security.load(Ordering::Acquire) {
            SECURITY_SID_UNSET => None,
            sid => Some(sid),
        }
    }
    /// Read a cached MAC label only when it belongs to `seq`. # C: O(1)
    pub fn security_sid_at(&self, seq: u32) -> Option<u32> {
        let sid = self.i_security.load(Ordering::Acquire);
        if sid == SECURITY_SID_UNSET { return None; }
        (self.i_security_seq.load(Ordering::Acquire) == seq).then_some(sid)
    }
    /// Read the security class selected with the cached label. # C: O(1)
    pub fn security_class_at(&self, seq: u32) -> Option<u16> {
        let class = self.i_security_class.load(Ordering::Acquire);
        if class == 0 || self.i_security.load(Ordering::Acquire) == SECURITY_SID_UNSET { return None; }
        (self.i_security_seq.load(Ordering::Acquire) == seq).then_some(class)
    }
    /// Publish the resolved MAC label. # C: O(1)
    ///
    /// Release-ordered against [`Self::security_sid`]: a reader that observes
    /// the label must observe every store the resolution made before it.
    pub fn set_security_sid(&self, sid: u32) {
        self.i_security.store(sid, Ordering::Release);
        self.i_security_class.store(0, Ordering::Release);
    }
    /// Publish a resolved MAC label with its policy generation. # C: O(1)
    pub fn set_security_sid_at(&self, sid: u32, seq: u32) {
        self.set_security_sid_class_at(sid, 0, seq);
    }
    /// Publish a resolved MAC label and an explicit security class. # C: O(1)
    pub fn set_security_sid_class_at(&self, sid: u32, class: u16, seq: u32) {
        self.i_security.store(sid, Ordering::Release);
        self.i_security_class.store(class, Ordering::Release);
        self.i_security_seq.store(seq, Ordering::Release);
    }
    /// Discard the cached MAC label so the next use resolves it again. # C: O(1)
    pub fn clear_security_sid(&self) {
        self.i_security.store(SECURITY_SID_UNSET, Ordering::Release);
        self.i_security_class.store(0, Ordering::Release);
        self.i_security_seq.store(0, Ordering::Release);
    }
    /// Bind a synthesized inode to the superblock that instantiated it. An
    /// inode may be attached repeatedly through aliases of ONE instance, but
    /// must never migrate between live superblocks. # C: O(1)
    /// Bind a synthesized inode to the superblock that publishes it.  Pseudo
    /// filesystems may mint leaves before their superblock exists, then bind
    /// those leaves when a path lookup crosses into the mounted tree.
    /// # C: O(1)
    pub fn bind_superblock(&self, sb: &Arc<SuperBlock>) -> bool {
        let mut owner = self.i_sb.write();
        match owner.upgrade() {
            Some(old) if !Arc::ptr_eq(&old, sb) => false,
            _ => { *owner = Arc::downgrade(sb); true }
        }
    }
    /// Mounted inodes share the superblock device, including through bind aliases.
    /// Detached synthetic inodes retain their backend identity. # C: O(log N_fs)
    pub fn stat_dev(&self) -> crate::Devt {
        self.stat_dev_with_super(self.i_sb().as_deref())
    }

    /// Compute st_dev with the owning superblock already pinned. # C: O(log N_fs)
    pub(crate) fn stat_dev_with_super(&self, sb: Option<&SuperBlock>) -> crate::Devt {
        if let Some(sb) = sb { return sb.dev_t(); }
        let fsid = self.i_fsid.load(Ordering::Relaxed);
        crate::Devt::from_kdev(crate::getattr::st_dev_for_fsid(fsid))
    }
    /// Backend filesystem identity. # C: O(1)
    pub fn fsid(&self) -> u64 {
        let f = self.i_fsid.load(Ordering::Relaxed);
        if f != 0 { f } else { self.i_sb().map(|s| s.s_dev).unwrap_or(0) }
    }
    /// Set the `i_fsid` override (`st_dev`). # C: O(1)
    pub fn set_fsid(&self, f: u64) { self.i_fsid.store(f, Ordering::Release); }
    /// Filesystem magic for `fstatfs`. # C: O(1)
    pub fn statfs_magic(&self) -> u64 { self.i_sb().map(|s| s.s_magic).unwrap_or(0) }
    /// Preferred I/O block size.
    ///
    /// A file whose pages ARE huge pages reports the huge size even with no
    /// superblock behind it (an anonymous `memfd_create(MFD_HUGETLB)` file):
    /// the value tells a program the unit it must align to, and answering the
    /// base page size for such a file tells it the wrong one.
    /// # C: O(1)
    pub fn blksize(&self) -> u32 {
        self.blksize_with_super(self.i_sb().as_deref())
    }

    pub(crate) fn blksize_with_super(&self, sb: Option<&SuperBlock>) -> u32 {
        if let Some(s) = sb { return s.s_blocksize; }
        match self.huge_page_size() { 0 => 4096, huge => huge as u32 }
    }
    /// `i_mapping` — the per-inode page cache. # C: O(1)
    pub fn i_mapping(&self) -> Option<&dyn AddressSpaceOps> { self.i_mapping.as_deref() }
    /// Canonical file reverse-map owner (`address_space->i_mmap`). # C: O(1)
    pub fn file_rmap(&self) -> Arc<vmm::FileRmap> {
        self.i_file_rmap.get_or_init(vmm::FileRmap::new)
    }
    /// `i_private` — backend-private state. # C: O(1)
    pub fn i_private(&self) -> &Arc<dyn Any + Send + Sync> { &self.i_private }
    /// Downcast `i_private` to a concrete backend state type. # C: O(1)
    pub fn private<T: Any + Send + Sync>(&self) -> Option<&T> { self.i_private.downcast_ref::<T>() }
    /// Clone the canonical `i_private` owner for work that outlives the
    /// current inode operation, such as an asynchronous filesystem I/O.
    /// # C: O(1)
    pub fn private_arc<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.i_private.clone().downcast::<T>().ok()
    }

    /// Typed snapshot of `i_crypt_info`. Common fscrypt owns the concrete
    /// object; filesystems only invoke its adapters. # C: O(1)
    pub fn crypt_info_as<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.i_crypt_info.lock().as_ref()?.clone().downcast::<T>().ok()
    }

    /// Publish `i_crypt_info` once and return the canonical winner. A type
    /// mismatch means a non-fscrypt owner occupied the reserved slot. # C: O(1)
    pub fn install_crypt_info<T: Any + Send + Sync>(&self, info: Arc<T>) -> Option<Arc<T>> {
        let mut slot = self.i_crypt_info.lock();
        if let Some(current) = slot.as_ref() { return current.clone().downcast::<T>().ok(); }
        *slot = Some(info.clone());
        Some(info)
    }

    /// Clear the fscrypt-owned inode information during key removal or
    /// eviction. The context remains on disk and may be resolved again. # C: O(1)
    /// Clear resolved encryption state during final inode eviction. # C: O(1)
    pub fn clear_crypt_info(&self) { *self.i_crypt_info.lock() = None; }
    /// Per-inode epoll subscribers. # C: O(1)
    pub fn poll_subscribers(&self) -> Option<&PollSubscribers> { self.poll_subs.get() }
    /// Clone the `Arc` backing the per-inode epoll subscriber set — a backend
    /// (FUSE `/dev/fuse`) whose channel state must notify the SAME subscriber set
    /// the poller registered on adopts this into its shared connection object.
    /// # C: O(1)
    pub fn poll_subscribers_arc(&self) -> Option<Arc<PollSubscribers>> {
        self.pollable.then(|| self.poll_subs.get_or_init(|| Arc::new(PollSubscribers::new())))
    }
    /// memfd seal-store carrier. # C: O(1)
    pub fn as_seal_carrier(&self) -> Option<&dyn SealCarrier> { self.seal_carrier.as_deref() }
    /// memfd seal word. # C: O(1)
    pub fn fcntl_seals(&self) -> Option<&AtomicU32> { self.as_seal_carrier().map(|c| c.seal_word()) }
    /// `i_version` raw word. # C: O(1)
    pub fn i_version_raw(&self) -> Option<&AtomicU64> { Some(&self.i_version) }
    /// `i_link` — inline fast-symlink body. # C: O(1)
    pub fn i_link(&self) -> Option<&[u8]> { self.i_link.as_deref() }
    /// `i_xattrs` — the inode's own xattr store, or `None` on a filesystem
    /// whose superblock carries no attribute handlers. # C: O(1)
    pub fn simple_xattrs(&self) -> Option<&crate::xattr::SimpleXattrs> { self.i_xattrs.get() }
    /// The inode-owned xattr slot, including any filesystem accounting owner. # C: O(1)
    pub(crate) fn xattr_slot(&self) -> &crate::xattr::XattrSlot { &self.i_xattrs }
    /// Join a node to a filesystem's xattr accounting at publication time. # C: O(1)
    pub fn attach_xattr_accounting(&self, account: alloc::sync::Arc<dyn crate::xattr::XattrAccounting>) {
        self.i_xattrs.attach_accounting(account);
    }
    /// State that this inode's filesystem HOLDS extended attributes (Linux
    /// `sb->s_xattr`), turning an attribute read from "not supported" into
    /// "no such attribute". Called where a node joins its superblock, for a
    /// filesystem whose nodes are minted by producers that do not know it.
    /// Idempotent. # C: O(1)
    pub fn declare_xattr_store(&self) { self.i_xattrs.declare(); }
    /// The `i_op` vtable. # C: O(1)
    pub fn i_op(&self) -> &dyn InodeOps { &*self.i_op }
    /// Retain the operation-table ownership for an inode clone. # C: O(1)
    pub fn i_op_ref(&self) -> crate::OperationRef<dyn InodeOps> { self.i_op.clone() }
    /// The `i_fop` vtable. # C: O(1)
    pub fn i_fop(&self) -> &dyn FileOps { &*self.i_fop }
    /// Snapshot `i_fop` into an open description. # C: O(1)
    pub fn i_fop_ref(&self) -> crate::OperationRef<dyn FileOps> { self.i_fop.clone() }

    /// Set `i_size`. # C: O(1)
    pub fn set_size(&self, size: u64) { self.i_size.store(size, Ordering::Relaxed); }
    /// Monotonic `i_size` extend. # C: O(1)
    pub fn i_size_fetch_max(&self, size: u64) { self.i_size.fetch_max(size, Ordering::AcqRel); }
    /// Set `i_blocks`. # C: O(1)
    pub fn set_blocks(&self, blocks: u64) { self.i_blocks.store(blocks, Ordering::Relaxed); }
    /// `i_blocks`. # C: O(1)
    pub fn blocks(&self) -> u64 { self.i_blocks.load(Ordering::Relaxed) }
    /// Set `i_flags`. # C: O(1)
    pub fn set_i_flags(&self, flags: u32) {
        // Directory removal is final for this inode even if fileattr sampled
        // its previous flags before the removal completed.
        let _ = self.i_flags.fetch_update(Ordering::Relaxed, Ordering::Relaxed,
            |old| Some(flags | (old & super::flags::S_DEAD)));
    }

    /// Check whether a directory still admits lookup or iteration. # C: O(1)
    pub(crate) fn check_live_dir(&self) -> crate::KResult<()> {
        if self.i_flags() & super::flags::S_DEAD != 0 { return Err(crate::VfsError::Enoent); }
        Ok(())
    }

    /// Commit a successful directory removal under the victim's exclusive i_rwsem.
    /// # C: backend-dependent
    pub(super) fn remove_directory(&self, remove: impl FnOnce() -> crate::KResult<()>) -> crate::KResult<()> {
        let _victim = self.inode_lock();
        self.check_live_dir()?;
        remove()?;
        self.i_flags.fetch_or(super::flags::S_DEAD, Ordering::Release);
        Ok(())
    }

    /// `IS_SYNC(inode)`: the `chattr +S` per-inode
    /// synchronous-write flag. Makes every write on this inode behave as if the
    /// description had `O_SYNC`, which is why `iocb_is_dsync` tests it
    /// alongside `IOCB_DSYNC`. # C: O(1)
    pub fn is_sync(&self) -> bool {
        self.i_flags.load(Ordering::Relaxed) & super::flags::S_SYNC != 0
    }

    /// `mapping->wb_err` — the writeback-error latch for this inode's
    /// address_space. # C: O(1)
    pub fn wb_err(&self) -> &crate::errseq::Errseq { &self.i_wb_err }

    /// `mapping_set_error`: record a
    /// deferred writeback failure so the NEXT `fsync`/`syncfs` reports it, even
    /// though the call that hit the error (background writeback, inode
    /// eviction, `msync`) had no one to return it to.
    ///
    /// Recorded in BOTH the inode's own latch and the superblock's `s_wb_err`,
    /// exactly as Linux does — the superblock copy is what lets `syncfs(2)`
    /// report an error whose inode has already been evicted, and it is why
    /// dropping a dirty inode is not a way to lose the failure.
    ///
    /// `errno` is the POSITIVE POSIX code; `0` is a no-op. # C: O(1)
    pub fn mapping_set_error(&self, errno: i32) {
        if errno <= 0 { return; }
        self.i_wb_err.set(errno as u32);
        if let Some(sb) = self.i_sb() { sb.s_wb_err.set(errno as u32); }
    }
    /// Replace permission bits, preserving `S_IFMT`. # C: O(1)
    pub fn set_perm(&self, perm: u16) -> KResult<()> {
        let ifmt = self.i_mode.load(Ordering::Relaxed) & (S_IFMT as u32);
        self.i_mode.store(ifmt | (perm as u32 & 0o7777), Ordering::Relaxed);
        Ok(())
    }
    /// `chown` field write. Writes the in-core `i_uid`/`i_gid`, then — for a
    /// synthesized inode that installed an [`OwnerPersist`](super::model::OwnerPersist)
    /// hook (cgroupfs) — writes the owner THROUGH to the backing store so it
    /// survives the inode being re-created on the next lookup (systemd cgroup
    /// delegation). No hook installed → the write-through is skipped, so every
    /// native-storage inode's chown is unchanged. # C: O(1) + backend
    pub fn set_owner(&self, uid: u32, gid: u32) -> KResult<()> {
        self.i_uid.store(uid, Ordering::Relaxed);
        self.i_gid.store(gid, Ordering::Relaxed);
        if let Some(h) = &self.owner_persist { h.persist_owner(uid, gid); }
        Ok(())
    }
    /// Update an already materialized inode after its backing filesystem has
    /// persisted ownership. The caller owns the persistence decision. # C: O(1)
    pub fn refresh_owner(&self, uid: u32, gid: u32) {
        self.i_uid.store(uid, Ordering::Relaxed);
        self.i_gid.store(gid, Ordering::Relaxed);
    }
    /// Project-id field write. # C: O(1)
    pub fn set_projid(&self, projid: u32) { self.i_projid.store(projid, Ordering::Relaxed); }
    /// utimes field write (Linux `inode_set_atime_to_ts` and friends). # C: O(1)
    pub fn set_times(&self, atime: Option<Timespec64>, mtime: Option<Timespec64>, ctime: Timespec64) -> KResult<()> {
        if let Some(a) = atime { store_ts(&self.i_atime_sec, &self.i_atime_nsec, a); }
        if let Some(m) = mtime { store_ts(&self.i_mtime_sec, &self.i_mtime_nsec, m); }
        store_ctime(&self.i_ctime_sec, &self.i_ctime_nsec, ctime);
        Ok(())
    }

    /// `igrab`. # C: O(1)
    pub fn igrab(&self) { self.i_count.fetch_add(1, Ordering::AcqRel); }
    /// `i_count` snapshot. # C: O(1)
    pub fn i_count(&self) -> u32 { self.i_count.load(Ordering::Acquire) }
    /// Drop one `i_count`; returns the prior value. # C: O(1)
    pub fn i_count_dec(&self) -> u32 { self.i_count.fetch_sub(1, Ordering::AcqRel) }
    /// Release a non-final hold without taking the inode state lock. # C: O(1) uncontended
    pub(crate) fn put_unless_last(&self) -> bool {
        self.i_count.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            if n > 1 { Some(n - 1) } else { None }
        }).is_ok()
    }
    /// `i_state` snapshot. # C: O(1)
    pub fn i_state(&self) -> u32 { self.i_state.load(Ordering::Acquire) }
    /// Set/clear `i_state` bits. # C: O(1)
    pub fn set_state(&self, set: u32, clear: u32) {
        let mut cur = self.i_state.load(Ordering::Acquire);
        loop {
            let new = (cur & !clear) | set;
            match self.i_state.compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
    }
    /// True iff being evicted. # C: O(1)
    pub fn is_freeing(&self) -> bool { self.i_state() & (I_FREEING | I_WILL_FREE) != 0 }
    /// `inode->dirtied_time_when` — wall-clock ns at which the pending lazy
    /// timestamp deferral started; `0` when none is pending. # C: O(1)
    pub fn dirtied_time_when(&self) -> u64 { self.dirtied_time_when.load(Ordering::Acquire) }
    /// Stamp the lazy-timestamp expiry clock. # C: O(1)
    pub fn set_dirtied_time_when(&self, ns: u64) { self.dirtied_time_when.store(ns, Ordering::Release); }
    /// `set_nlink`. # C: O(1)
    pub fn set_nlink(&self, n: u32) { self.i_nlink.store(n, Ordering::Relaxed); }
    /// `inc_nlink` (saturating). # C: O(1)
    pub fn inc_nlink(&self) {
        let _ = self.i_nlink.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_add(1)));
    }
    /// `drop_nlink` (saturating at 0). # C: O(1)
    pub fn drop_nlink(&self) {
        let _ = self.i_nlink.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_sub(1)));
    }
    /// Atomically remove one hard-link name and report whether it was the last. # C: O(1)
    pub fn drop_link(&self) -> bool {
        let prev = self.i_nlink.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_sub(1)));
        matches!(prev, Ok(n) if n <= 1)
    }
}
