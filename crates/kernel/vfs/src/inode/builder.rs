extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use core::any::Any;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64};
use sync::{Inode as InodeClass, RwLock, Spinlock};

use crate::file_ops::FileOps;
use crate::inode_ops::InodeOps;
use crate::mapping::AddressSpaceOps;
use crate::poll_subs::PollSubscribers;
use crate::quota::InodeDquots;
use crate::superblock::SuperBlock;
use crate::timespec::Timespec64;
use crate::types::{Ino, S_IFDIR};
use crate::OperationRef;

use super::model::{Inode, OwnerPersist, SealCarrier};

/// Builder for [`Inode`] — the one constructor every `make_*_inode` / `iget`
/// build closure funnels through.
pub struct InodeBuilder {
    ino:          Ino,
    mode:         u32,
    i_op:         OperationRef<dyn InodeOps>,
    i_fop:        OperationRef<dyn FileOps>,
    sb:           Weak<SuperBlock>,
    size:         u64,
    blocks:       u64,
    nlink:        Option<u32>,
    uid:          u32,
    gid:          u32,
    projid:       u32,
    flags:        u32,
    rdev:         u32,
    generation:   Option<u32>,
    fsid:         u64,
    atime:        Timespec64,
    mtime:        Timespec64,
    ctime:        Timespec64,
    btime:        Option<Timespec64>,
    version:      u64,
    mapping:      Option<Arc<dyn AddressSpaceOps>>,
    file_rmap:    Option<Arc<vmm::FileRmap>>,
    lazy_file_rmap: bool,
    private:      Option<Arc<dyn Any + Send + Sync>>,
    poll_subs:    Option<Arc<PollSubscribers>>,
    lazy_poll_subs: bool,
    seal_carrier: Option<Arc<dyn SealCarrier>>,
    owner_persist:Option<Arc<dyn OwnerPersist>>,
    link:         Option<Box<[u8]>>,
    xattrs:       Option<crate::xattr::SimpleXattrs>,
    xattr_account: Option<Arc<dyn crate::xattr::XattrAccounting>>,
}

impl InodeBuilder {
    /// Start a build with the inode number, full `umode_t`, and the two vtables. # C: O(1)
    pub fn new(ino: Ino, mode: u32, i_op: Arc<dyn InodeOps>, i_fop: Arc<dyn FileOps>) -> Self {
        Self::new_ref(ino, mode, OperationRef::owned(i_op), OperationRef::owned(i_fop))
    }

    /// Build with operation tables that already carry their static or dynamic
    /// ownership. # C: O(1)
    pub fn new_ref(ino: Ino, mode: u32, i_op: OperationRef<dyn InodeOps>,
                   i_fop: OperationRef<dyn FileOps>) -> Self {
        InodeBuilder {
            ino, mode, i_op, i_fop, sb: Weak::new(), size: 0, blocks: 0, nlink: None, uid: 0, gid: 0,
            projid: 0, flags: 0, rdev: 0, generation: None, fsid: 0, atime: Timespec64::ZERO, mtime: Timespec64::ZERO, ctime: Timespec64::ZERO, btime: None,
            version: 0, mapping: None, file_rmap: None, lazy_file_rmap: false,
            private: None, poll_subs: None, lazy_poll_subs: false, seal_carrier: None,
            owner_persist: None, link: None, xattrs: None, xattr_account: None,
        }
    }

    /// Build from immortal operation tables without allocation or refcounting.
    /// # C: O(1)
    pub fn new_static(ino: Ino, mode: u32, i_op: &'static dyn InodeOps,
                      i_fop: &'static dyn FileOps) -> Self {
        Self::new_ref(ino, mode, OperationRef::static_ref(i_op), OperationRef::static_ref(i_fop))
    }
    pub fn sb(mut self, sb: Weak<SuperBlock>) -> Self { self.sb = sb; self }
    pub fn size(mut self, n: u64) -> Self { self.size = n; self }
    pub fn blocks(mut self, n: u64) -> Self { self.blocks = n; self }
    pub fn nlink(mut self, n: u32) -> Self { self.nlink = Some(n); self }
    pub fn owner(mut self, uid: u32, gid: u32) -> Self { self.uid = uid; self.gid = gid; self }
    pub fn projid(mut self, projid: u32) -> Self { self.projid = projid; self }
    pub fn i_flags(mut self, f: u32) -> Self { self.flags = f; self }
    pub fn rdev(mut self, d: u32) -> Self { self.rdev = d; self }
    /// Stamp the backend's own `i_generation` (an on-disk filesystem reads it
    /// from the inode). Left unset, [`Self::build`] mints one from the
    /// superblock instead. # C: O(1)
    pub fn generation(mut self, g: u32) -> Self { self.generation = Some(g); self }
    pub fn fsid(mut self, f: u64) -> Self { self.fsid = f; self }
    pub fn times(mut self, a: Timespec64, m: Timespec64, c: Timespec64) -> Self { self.atime = a; self.mtime = m; self.ctime = c; self }
    pub fn btime(mut self, b: Timespec64) -> Self { self.btime = Some(b); self }
    pub fn version(mut self, v: u64) -> Self { self.version = v; self }
    pub fn mapping(mut self, m: Arc<dyn AddressSpaceOps>) -> Self { self.mapping = Some(m); self }
    pub fn file_rmap(mut self, rmap: Arc<vmm::FileRmap>) -> Self { self.file_rmap = Some(rmap); self }
    /// Defer reverse-map state for an inode whose operations reject mmap. # C: O(1)
    pub fn lazy_file_rmap(mut self) -> Self { self.lazy_file_rmap = true; self }
    pub fn private(mut self, p: Arc<dyn Any + Send + Sync>) -> Self { self.private = Some(p); self }
    pub fn poll_subs(mut self, p: PollSubscribers) -> Self { self.poll_subs = Some(Arc::new(p)); self }
    pub fn poll_subs_arc(mut self, p: Arc<PollSubscribers>) -> Self { self.poll_subs = Some(p); self }
    /// Advertise a poll source whose queue is allocated only when a consumer
    /// first asks to subscribe. Event sites can still probe it without
    /// allocating. # C: O(1)
    pub fn lazy_poll_subs(mut self) -> Self { self.lazy_poll_subs = true; self }
    pub fn seal_carrier(mut self, c: Arc<dyn SealCarrier>) -> Self { self.seal_carrier = Some(c); self }
    /// Install a backend chown write-through ([`OwnerPersist`]) — a synthesized
    /// inode (cgroupfs) uses it so `chown(2)` persists to the backing store. # C: O(1)
    pub fn owner_persist(mut self, p: Arc<dyn OwnerPersist>) -> Self { self.owner_persist = Some(p); self }
    pub fn link(mut self, body: Box<[u8]>) -> Self { self.link = Some(body); self }
    pub fn xattrs(mut self, x: crate::xattr::SimpleXattrs) -> Self { self.xattrs = Some(x); self }
    /// Install a per-mount xattr byte-accounting owner with the store. # C: O(1)
    pub fn xattrs_with_accounting(mut self, x: crate::xattr::SimpleXattrs,
                                  a: Arc<dyn crate::xattr::XattrAccounting>) -> Self {
        self.xattrs = Some(x); self.xattr_account = Some(a); self
    }

    /// Finish the build. # C: O(1)
    pub fn build(self) -> Arc<Inode> {
        let nlink = self.nlink.unwrap_or_else(|| default_nlink(self.mode));
        // A backend-supplied generation is authoritative and stable across
        // eviction+reload — that is what makes an on-disk handle outlive the
        // inode cache. With none, the OWNING SUPERBLOCK mints one, so two
        // in-memory inodes that reuse a number are still distinguishable by a
        // decoded handle. An inode built before its superblock exists gets 0,
        // the "unversioned" wildcard (`export::GENERATION_ANY`).
        let generation = match self.generation {
            Some(g) => g,
            None    => self.sb.upgrade().map_or(crate::export::GENERATION_ANY,
                                                |sb| sb.next_inode_generation()),
        };
        Arc::new(Inode {
            i_ino: self.ino,
            i_mode: AtomicU32::new(self.mode),
            i_size: AtomicU64::new(self.size),
            i_blocks: AtomicU64::new(self.blocks),
            i_nlink: AtomicU32::new(nlink),
            i_uid: AtomicU32::new(self.uid),
            i_gid: AtomicU32::new(self.gid),
            i_projid: AtomicU32::new(self.projid),
            i_flags: AtomicU32::new(self.flags),
            i_rdev: self.rdev,
            i_generation: generation,
            i_atime_sec: AtomicI64::new(self.atime.sec),
            i_atime_nsec: AtomicU32::new(self.atime.nsec),
            i_mtime_sec: AtomicI64::new(self.mtime.sec),
            i_mtime_nsec: AtomicU32::new(self.mtime.nsec),
            i_ctime_sec: AtomicI64::new(self.ctime.sec),
            i_ctime_nsec: AtomicU32::new(self.ctime.nsec),
            i_btime: self.btime,
            i_writecount: core::sync::atomic::AtomicI32::new(0),
            i_readcount: core::sync::atomic::AtomicI32::new(0),
            i_state: AtomicU32::new(0),
            dirtied_time_when: AtomicU64::new(0),
            i_count: AtomicU32::new(1),
            i_lock: Spinlock::new(()),
            i_version: AtomicU64::new(self.version),
            i_fsid: AtomicU64::new(self.fsid),
            i_sb: RwLock::<Weak<SuperBlock>, InodeClass>::new(self.sb),
            i_mapping: self.mapping,
            i_wb_err: crate::errseq::Errseq::new(),
            i_file_rmap: crate::lazy_arc::LazyArc::new(if self.lazy_file_rmap {
                self.file_rmap
            } else {
                Some(self.file_rmap.unwrap_or_else(vmm::FileRmap::new))
            }),
            i_fsnotify_mask_counts: [const { AtomicU32::new(0) }; 32],
            i_op: self.i_op,
            i_fop: self.i_fop,
            i_private: self.private.unwrap_or_else(|| Arc::new(())),
            i_crypt_info: Spinlock::new(None),
            pollable: self.lazy_poll_subs || self.poll_subs.is_some(),
            poll_subs: crate::lazy_arc::LazyArc::new(self.poll_subs),
            seal_carrier: self.seal_carrier,
            owner_persist: self.owner_persist,
            i_link: self.link,
            i_xattrs: match (self.xattrs, self.xattr_account) {
                (Some(x), Some(a)) => crate::xattr::XattrSlot::with_store_accounting(x, a),
                (Some(x), None) => crate::xattr::XattrSlot::with_store(x),
                (None, _) => crate::xattr::XattrSlot::absent(),
            },
            i_acl: super::acl::AclCache::new(),
            i_dquot: InodeDquots::new(),
            i_rwsem: super::rwsem::InodeRwsem::new(),
            i_flctx: super::file_lock::FileLockContext::new(),
            i_windows_share: super::windows_share::WindowsShareContext::new(),
            i_windows_close: super::windows_close::WindowsCloseContext::new(),
            i_windows_attributes: AtomicU32::new(
                super::windows_attributes::WindowsFileAttributes::initial(
                    self.mode as u16 & crate::types::S_IFMT == crate::types::S_IFDIR,
                    self.mode as u16 & 0o222 == 0,
                ).raw()),
            i_reparse_tag: AtomicU32::new(0),
            i_reparse_data: Spinlock::new(alloc::vec::Vec::new()),
            i_security: AtomicU32::new(super::metadata::SECURITY_SID_UNSET),
            i_security_class: core::sync::atomic::AtomicU16::new(0),
            i_security_seq: AtomicU32::new(0),
        })
    }
}

fn default_nlink(mode: u32) -> u32 {
    if (mode as u16 & crate::types::S_IFMT) == S_IFDIR { 2 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{default_file_ops, default_inode_ops, mk_mode, FileType};

    #[test]
    fn private_placeholder_is_deferred_until_build() {
        let builder = InodeBuilder::new(
            1,
            mk_mode(FileType::Fifo, 0),
            default_inode_ops(),
            default_file_ops(),
        );
        assert!(builder.private.is_none());
    }

    #[test]
    fn supplied_private_payload_replaces_no_allocation() {
        let payload = Arc::new(37_u64);
        let builder = InodeBuilder::new(
            2,
            mk_mode(FileType::Fifo, 0),
            default_inode_ops(),
            default_file_ops(),
        )
        .private(payload.clone());
        let stored = builder.private.as_ref().expect("private payload");
        assert_eq!(stored.downcast_ref::<u64>(), Some(&37));
        assert_eq!(Arc::strong_count(&payload), 2);
    }

    #[test]
    fn static_operation_tables_stay_non_refcounted() {
        static IOPS: crate::DefaultInodeOps = crate::DefaultInodeOps;
        static FOPS: crate::DefaultFileOps = crate::DefaultFileOps;
        let inode = InodeBuilder::new_static(
            3,
            mk_mode(FileType::Fifo, 0),
            &IOPS,
            &FOPS,
        )
        .build();
        assert!(inode.i_op_ref().is_static());
        assert!(inode.i_fop_ref().is_static());
    }
}
