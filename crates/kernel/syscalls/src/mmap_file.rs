// File-backed mmap wiring per `11§4` + `17§5`. Bridges
// `vfs::Inode` into the `vmm::FileBacking` trait the demand-page
// handler dispatches on. Ext4 regular files and shmem use the inode's
// address space. A backing supplies a read cache for inodes without one.
// A stacking filesystem's file is mapped through the backing file its
// `FileOps::mmap_backing_file` names (Linux `backing_file_mmap`): pages come
// from that file, while name and identity stay the mapper's file.

use alloc::sync::Arc;

use block::{BlockError, CachedPage, InodeId, KResult as BlockResult, PageCache};
use vfs::MAY_WRITE;
use vfs::inode::inode_owner_or_capable;
use vfs::idmap::IDENTITY;
use vmm::{FileBacking, FileBackingError, SharedFrame};

/// File backing for `VmaBacking::File`.
pub struct InodeFileBacking {
    /// The open file whose pages this mapping is made of (Linux `vm_file`).
    file: vfs::FileRef,
    /// The file the mapper named (Linux `file_user_inode`): what
    /// `/proc/<pid>/maps`, a core dump and `mprotect` see. Same as `file`
    /// unless that is a stacking filesystem's backing file.
    user: vfs::FileRef,
    /// Read fallback for an inode without an address space.
    cache: PageCache,
    /// Path this backing was established from, for the mapping table a core
    /// dump carries. Empty when the mapper had no name for the object.
    path: alloc::vec::Vec<u8>,
    /// `FMODE_NOREUSE` on the fd this mapping was established through
    /// (`vmm::FileBacking::noreuse`), snapshotted at `mmap(2)` time — see
    /// that trait method's doc for why this is a snapshot, not a live read.
    noreuse: bool,
}

impl InodeFileBacking {
    /// Map `file`, through its backing file when it has one. Retains both
    /// open descriptions until the last mapping releases this backing.
    /// # Ctx: process # Sleeps: y # C: O(1) + backing-file resolution
    pub fn new(file: vfs::FileRef, path: alloc::vec::Vec<u8>) -> Result<Arc<Self>, vfs::VfsError> {
        let data = file.f_op().mmap_backing_file(&file)?.unwrap_or_else(|| file.clone());
        Ok(Self::over(data, file, path))
    }

    /// # C: O(1)
    fn over(file: vfs::FileRef, user: vfs::FileRef, path: alloc::vec::Vec<u8>) -> Arc<Self> {
        let noreuse = user.f_mode().contains(vfs::Fmode::NOREUSE);
        Arc::new(Self { file, user, cache: PageCache::new(), path, noreuse })
    }
}

/// Pseudo-file name of the shmem object a `MAP_SHARED|MAP_ANONYMOUS` mapping
/// is built on; maps render it `/dev/zero (deleted)`.
pub(crate) const SHARED_ANON_NAME: &str = "dev/zero";
/// Pseudo-file name of the hugetlbfs object behind `MAP_HUGETLB|MAP_ANONYMOUS`;
/// maps render it `/anon_hugepage (deleted)`.
pub(crate) const ANON_HUGEPAGE_NAME: &str = "anon_hugepage";

/// Give shared-anonymous and SysV memory a single open file description at
/// creation, on an unhashed pseudo dentry called `name` (rendered
/// `/<name> (deleted)`, like every never-linked pseudo file).
/// # C: O(1)
pub fn anonymous_file(created: vfs::InodeHold, name: &str) -> vfs::FileRef {
    let inode = created.inode();
    let dentry = vfs::dcache::d_alloc_pseudo(name, inode.clone(), &crate::anon_dname::MEMFD_OPS);
    vfs::File::new_anonymous(inode.clone(), dentry, vfs::OpenFlags::O_RDWR, sched::cred::current_vfs_file_cred())
}

/// Backing for an [`anonymous_file`]: its map path is the pseudo dentry's
/// rendered name, which `/proc/<pid>/maps` and a core dump's file table show.
/// # C: O(name.len())
pub fn anonymous_backing(created: vfs::InodeHold, name: &str) -> Arc<InodeFileBacking> {
    let file = anonymous_file(created, name);
    let path = file.dentry().dentry_path(None).into_bytes();
    InodeFileBacking::over(file.clone(), file, path)
}

const PAGE: usize = 4096;

impl FileBacking for InodeFileBacking {
    fn mprotect(&self, shared_write: bool, executable: bool, execmod: bool) -> Result<(), FileBackingError> {
        ::fs::selinux::perm::mprotect_file(self.user.inode(), shared_write, executable, execmod)
            .map_err(vfs_error)
    }
    fn dev(&self) -> u64 { u64::from(self.user.inode().stat_dev().raw()) }

    /// `hstate_file` — the huge-page granule this file's pages ARE, or 0 for a
    /// file of ordinary base pages. Read from the inode's own filesystem, so a
    /// mapping cannot disagree with the file it maps about how big its pages
    /// are.
    /// # C: O(1)
    fn huge_page_size(&self) -> u64 { self.file.inode().huge_page_size() }

    /// A private mapping's write gets a copy of the huge page that only that
    /// mapping owns, so the write never reaches the file or any other mapper.
    /// # C: O(huge page)
    /// # Safety
    /// The caller pins the source huge frame of this backing throughout the copy.
    unsafe fn huge_cow_frame(&self, source_pa: u64) -> Result<Option<SharedFrame>, FileBackingError> {
        // SAFETY: the MM holds the mapping source pinned during this call.
        unsafe { self.file.inode().huge_cow_frame(source_pa) }
            .map(|frame| frame.map(|frame| SharedFrame { pa: frame.pa, map_ref_held: frame.map_ref_held }))
            .map_err(vfs_error)
    }

    /// # C: O(log nr)
    fn huge_put_frame(&self, pa: u64) { self.file.inode().huge_put_frame(pa) }

    /// Read through the inode's address space when present. The fallback
    /// caches page-aligned reads from the inode. The fault handler zero-fills
    /// the tail of a short read.
    fn read_at(&self, off: u64, dst: &mut [u8]) -> Result<usize, FileBackingError> {
        if let Some(m) = self.file.inode().i_mapping() {
            return m.read_at(off, dst).map_err(vfs_error);
        }
        let mut written = 0usize;
        let inode_id = InodeId(self.file.inode().ino());
        // DIAG (debug-mount): every File-fault re-read of the libc .data/.bss
        // region (file off 0x1e6000..0x1e8000). If the lock page (0x1e7000) is
        // served MORE THAN ONCE for a process, a re-fault discarded ld.so's
        // .bss zero-fill — that's the wedge.
        #[cfg(feature = "debug-atexit")]
        if off >= 0x1e6000 && off < 0x1e8000 {
            let pid = sched::live::current().map(|c| c.tid).unwrap_or(0);
            klog::write_raw(b"[mnt] FILEREAD ino=");
            klog::write_hex_u64(self.file.inode().ino());
            klog::write_raw(b" off=");
            klog::write_hex_u64(off);
            klog::write_raw(b" pid=");
            klog::write_dec_u64(pid as u64);
            klog::write_raw(b"\n");
        }
        while written < dst.len() {
            let cur_off = off + written as u64;
            let page_off = cur_off & !((PAGE - 1) as u64);
            let in_page  = (cur_off - page_off) as usize;
            let want     = core::cmp::min(PAGE - in_page, dst.len() - written);
            let inode = Arc::clone(self.file.inode());
            let p_off = page_off;
            let page_res: BlockResult<Arc<CachedPage>> = self.cache.read_page_with(
                inode_id,
                page_off,
                || -> BlockResult<alloc::vec::Vec<u8>> {
                    let mut buf = alloc::vec![0u8; PAGE];
                    match inode.read(p_off, &mut buf) {
                        Ok(n) => {
                            if n < PAGE {
                                for byte in &mut buf[n..] { *byte = 0; }
                            }
                            Ok(buf)
                        }
                        Err(_) => Err(BlockError::Eio),
                    }
                },
            );
            let page: Arc<CachedPage> = match page_res {
                Ok(p) => p,
                Err(_) => return if written == 0 { Err(FileBackingError::Io) } else { Ok(written) },
            };
            let data = page.data.lock();
            let avail = core::cmp::min(want, data.len().saturating_sub(in_page));
            if avail == 0 {
                // Past page bounds (cache filled to PAGE_BYTES; this
                // means a malformed in_page > PAGE). Bail.
                break;
            }
            dst[written..written + avail]
                .copy_from_slice(&data[in_page..in_page + avail]);
            written += avail;
            if avail < want {
                // Short read at end-of-file.
                break;
            }
        }
        // DIAG (debug-mount): for the libc lock page (off 0x1e7000) log the
        // byte the page cache SERVES at the lock offset 0xfe8. Correct file
        // content there is 0x73 ('s' from rodata that overlaps .bss). If this
        // is 0x73 → page cache is fine and the wedge is ld.so's memset not
        // persisting; if it's wrong (e.g. 0x2f '/') the page cache served the
        // wrong offset.
        #[cfg(feature = "debug-atexit")]
        if off == 0x1e7000 && dst.len() >= 0xfe9 {
            let pid = sched::live::current().map(|c| c.tid).unwrap_or(0);
            klog::write_raw(b"[mnt] LOCKBYTE ino=");
            klog::write_hex_u64(self.file.inode().ino());
            klog::write_raw(b" served0xfe8=");
            klog::write_hex_u64(dst[0xfe8] as u64);
            klog::write_raw(b" pid=");
            klog::write_dec_u64(pid as u64);
            klog::write_raw(b"\n");
        }
        Ok(written)
    }

    fn size_hint(&self) -> u64 { self.file.inode().size() }
    fn ino(&self) -> u64 { self.user.inode().ino() }
    fn i_nlink(&self) -> u32 { self.user.inode().nlink() }
    fn i_mode(&self) -> u16 { self.user.inode().i_mode() }

    /// # C: O(1)
    fn map_path(&self) -> Option<&[u8]> {
        if self.path.is_empty() { None } else { Some(&self.path) }
    }

    /// # C: O(1)
    fn noreuse(&self) -> bool { self.noreuse }

    /// The inode's kernel identity — the address of the refcounted `InodeRef`
    /// the inode cache hands to every opener of this file. Every mapping of one
    /// file therefore reports the same value, which is what lets a shared futex
    /// in a `MAP_SHARED` file page be keyed on the file rather than on a
    /// physical page that eviction and re-read can move.
    /// # C: O(1)
    fn object_id(&self) -> u64 { Arc::as_ptr(self.file.inode()) as *const u8 as u64 }
    fn file_rmap(&self) -> Option<Arc<vmm::FileRmap>> { Some(self.file.inode().file_rmap()) }
    /// MAP_SHARED: defer to the inode's page-frame store (tmpfs/memfd return
    /// a real frame; other inodes default to None → copy path). # C: O(log N)
    fn shared_frame(&self, off: u64) -> Result<Option<SharedFrame>, FileBackingError> {
        self.file.inode().mmap_shared_frame(off)
            .map(|frame| frame.map(|frame| SharedFrame { pa: frame.pa, map_ref_held: frame.map_ref_held }))
            .map_err(vfs_error)
    }

    fn resident_huge_frame(&self, off: u64) -> Result<Option<SharedFrame>, FileBackingError> {
        let Some(mapping) = self.file.inode().i_mapping() else { return Ok(None); };
        mapping.resident_huge_frame(off)
            .map(|frame| frame.map(|frame| SharedFrame { pa: frame.pa, map_ref_held: frame.map_ref_held }))
            .map_err(vfs_error)
    }

    /// Forward the filesystem's direct-access frame owner. DAX mappings do
    /// not acquire a PMM reference: the block device owns the physical range.
    /// # C: O(1) or filesystem mapping
    fn dax_frame(&self, off: u64) -> Option<u64> { self.file.inode().mmap_dax_frame(off) }

    /// MAP_SHARED write fault: tell the inode's address space before the write
    /// is allowed to land, so the filesystem can reserve the block, refuse an
    /// unwritable object, zero a post-EOF tail and dirty the page. An inode with
    /// no address space has nothing to tell. # C: O(indirection depth) blocks
    fn page_mkwrite(&self, off: u64) -> Result<(), FileBackingError> {
        if self.file.inode().is_swapfile() { return Err(FileBackingError::Io); }
        self.file.inode().mmap_page_mkwrite(off).map_err(vfs_error)
    }

    /// Memory-backed shared storage is a property of the inode's address
    /// space, not of this handle to it. # C: O(1)
    fn is_shmem(&self) -> bool {
        self.file.inode().i_mapping().is_some_and(|m| m.is_shmem())
    }

    /// Publish a new shmem page only if the inode index was empty and the
    /// nonblocking PTE commit accepted its prospective mapping reference.
    /// Returns false when another index owner won. The callback consumes the
    /// mapping reference on success; the backing releases it on failure.
    fn fill_hole(&self, off: u64, bytes: &[u8], install: &mut dyn FnMut(u64) -> bool) -> Result<bool, FileBackingError> {
        self.file.inode().i_mapping().ok_or(FileBackingError::OpNotSupp)?.fill_hole(off, bytes, install)
            .map_err(vfs_error)
    }

    /// Cached-only fault-around lookup. Inodes without a frame-backed
    /// address_space keep using the one-page copy fault path: their generic
    /// byte-vector cache cannot safely be installed as a PMM PTE.
    fn fault_around_frame(&self, off: u64) -> Result<Option<SharedFrame>, FileBackingError> {
        let Some(mapping) = self.file.inode().i_mapping() else { return Ok(None); };
        mapping.fault_around_frame(off)
            .map(|frame| frame.map(|frame| SharedFrame {
                pa: frame.pa,
                map_ref_held: frame.map_ref_held,
            }))
            .map_err(vfs_error)
    }

    /// # C: O(log N_pages)
    fn backing_holds_page(&self, off: u64) -> bool {
        self.file.inode().i_mapping().is_some_and(|m| m.backing_holds_page(off))
    }

    /// # C: O(populated pages)
    fn page_counts(&self) -> (u64, u64) {
        self.file.inode().i_mapping().map_or((0, 0), |m| m.page_counts())
    }

    /// `msync(MS_SYNC)`/range fsync writeback over the inode address_space.
    /// Inodes without an address_space have no mapped dirty frame store here.
    /// # C: O(N_dirty in range)
    fn writeback_range(&self, start: u64, end: u64) -> Result<(), ()> {
        if let Some(m) = self.file.inode().i_mapping() { m.writeback_range(start, end) } else { Ok(()) }
    }

    /// `msync(MS_SYNC)` durability leg — `vfs_fsync_range(vm_file, .., 1)`.
    /// `Inode::mapping_fsync_range` runs the same ordering as an fd `fsync`:
    /// writeback, then the journal commit + device barrier. `end` is exclusive
    /// here and inclusive there. # C: O(N_dirty in range) + O(journal tx)
    fn fsync_range(&self, start: u64, end: u64) -> Result<(), ()> {
        let end_incl = if end == 0 { return Ok(()) } else { end - 1 };
        self.file.inode().mapping_fsync_range(start, end_incl).map_err(|_| ())
    }

    /// Non-faulting `mincore(2)` page-cache query. # C: O(log N_pages)
    fn mincore_page(&self, off: u64) -> bool {
        if let Some(m) = self.file.inode().i_mapping() {
            return m.mincore_page(off);
        }
        let page_off = off & !((PAGE - 1) as u64);
        self.cache.lookup(InodeId(self.file.inode().ino()), page_off)
            .map_or(false, |p| p.flags().contains(block::PageFlags::UPTODATE))
    }

    /// Linux `can_do_mincore()` file leg. # C: O(permission-check)
    fn mincore_can_reveal(&self) -> bool {
        let cred = sched::cred::current_vfs_cred();
        inode_owner_or_capable(&IDENTITY, self.file.inode().as_ref(), &cred)
            || self.file.inode().permission(MAY_WRITE, &cred).is_ok()
    }

    /// `MADV_REMOVE` file punch-hole leg — Linux `madvise_remove` issues
    /// `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`. # C: filesystem-dependent
    fn madvise_remove(&self, off: u64, len: u64) -> Result<(), FileBackingError> {
        let mode = vfs::uapi::FALLOC_FL_PUNCH_HOLE | vfs::uapi::FALLOC_FL_KEEP_SIZE;
        self.file.inode().fallocate(mode, off, len).map_err(|e| match e {
            vfs::VfsError::Eacces => FileBackingError::Acces,
            vfs::VfsError::Ebadf => FileBackingError::Badf,
            vfs::VfsError::Einval => FileBackingError::Inval,
            vfs::VfsError::Eio => FileBackingError::Io,
            vfs::VfsError::Enomem => FileBackingError::NoMem,
            vfs::VfsError::Eagain => FileBackingError::Again,
            vfs::VfsError::Eopnotsupp => FileBackingError::OpNotSupp,
            _ => FileBackingError::Inval,
        })
    }

    fn madvise_pageout(&self, off: u64, len: u64) -> Option<Result<usize, FileBackingError>> {
        self.file.inode().i_mapping()?.madvise_pageout(off, len).map(|result| result.map_err(vfs_error))
    }
}

fn vfs_error(e: vfs::VfsError) -> FileBackingError {
    match e {
        vfs::VfsError::Enomem => FileBackingError::NoMem,
        vfs::VfsError::Eacces => FileBackingError::Acces,
        vfs::VfsError::Ebadf => FileBackingError::Badf,
        vfs::VfsError::Einval => FileBackingError::Inval,
        vfs::VfsError::Eagain => FileBackingError::Again,
        vfs::VfsError::Eopnotsupp => FileBackingError::OpNotSupp,
        _ => FileBackingError::Io,
    }
}
