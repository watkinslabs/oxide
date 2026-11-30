use alloc::string::String;
use alloc::vec::Vec;
use vfs::inode_ops::InodeOps;
use vfs::{Inode, InodeRef, KResult, VfsError};
use crate::rootfs::inode::data::{Ext4FileData, get_inode_xattr, remove_inode_xattr, set_inode_xattr};
use super::sync_file::fs_err;

/// `inode_operations` for a regular ext4 file: metadata + truncate /
/// fallocate. Namespace ops (lookup/...) stay the trait default. Shared
/// (ZST) across every file inode. # C: O(1)
pub(crate) struct Ext4RegInodeOps;

/// `bmap` reports zero for an unmapped logical filesystem block.
const BMAP_HOLE: u64 = 0;

impl InodeOps for Ext4RegInodeOps {
    fn swapfile_backing(&self, inode: &InodeRef)
        -> KResult<Option<alloc::sync::Arc<dyn core::any::Any + Send + Sync>>> {
        let backing = crate::rootfs::swapfile::swapfile_backing(inode)?;
        Ok(Some(alloc::sync::Arc::new(backing)))
    }

    /// `ext4_bmap`: translate one logical ext4 block through the authoritative
    /// extent tree.  Swapfile activation uses this same mapping to reject
    /// holes and unwritten extents before it can expose persistent swap I/O.
    /// # C: O(number of extents)
    fn bmap(&self, inode: &Inode, block: u64) -> KResult<u64> {
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        let runs = d.st.mount.extent_map(d.ino).map_err(|e| fs_err(&d.st, e))?;
        for (logical, physical, len, unwritten) in runs {
            let run_start = logical as u64;
            let run_len = len as u64;
            let run_end = run_start.checked_add(run_len).ok_or(VfsError::Eio)?;
            if block < run_start || block >= run_end { continue; }
            if unwritten { return Ok(BMAP_HOLE); }
            return physical.checked_add(block - run_start).ok_or(VfsError::Eio);
        }
        Ok(BMAP_HOLE)
    }

    fn truncate(&self, inode: &Inode, len: u64) -> KResult<()> {
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        let _mutation = d.begin_swap_mutation(inode)?;
        let _admission = d.exclude_dio();
        // SAFETY: truncate runs in process context and holds no spinlock; the
        // invalidate semaphore may sleep while an mmap/cache reader drains.
        let _invalidate = unsafe { d.frames.invalidate_lock.write() };
        d.st.mount.truncate_file_inode(d.ino, inode.size(), len, None).map_err(|e| fs_err(&d.st, e))?;
        super::super::data::publish_size(inode, len);
        d.refresh_inode_usage(inode);
        d.frames.truncate_pages(inode, len)
    }

    /// `ext4_fallocate` — mode dispatch lives in `fallocate.rs`; this slot adds
    /// the `file_modified` timestamp stamp Linux runs before the extent work.
    /// The allocation mutates the file even under KEEP_SIZE, so mtime + ctime
    /// advance regardless of whether `i_size` moved. # C: O(len/blocksize)
    fn fallocate(&self, inode: &Inode, mode: u32, off: u64, len: u64) -> KResult<()> {
        crate::rootfs::inode::fallocate::ext4_fallocate(inode, mode, off, len)?;
        let raw = vfs::inode_times::realtime_now_ns();
        if raw != 0 {
            let now = vfs::inode_times::current_time(inode, raw);
            self.update_time(inode, now, vfs::S_MTIME | vfs::S_CTIME)?;
        }
        Ok(())
    }

    /// `ext4_getattr`. Beyond the generic fill this reports the six attribute
    /// bits the on-disk flag word carries. Reporting them needs the ON-DISK
    /// `i_flags`, not the generic VFS flag word, which mirrors only two of the
    /// six — which is why compressed/encrypted/nodump/verity were invisible.
    /// # C: O(1) + one inode read
    fn getattr(&self, inode: &Inode, idmap: &vfs::idmap::Idmap, sb: Option<&vfs::superblock::SuperBlock>,
               request_mask: u32, query_flags: u32) -> vfs::getattr::Kstat
    {
        let _ = query_flags; // a local filesystem's attributes are always current
        let mut k = vfs::getattr::generic_fillattr_with_super(inode, idmap, sb);
        if let Some(d) = inode.private::<Ext4FileData>() {
            // `generic_fillattr` already reported `inode->i_blocks`, which this
            // filesystem keeps current in memory, and the flags word is held
            // beside it. `ext4_getattr` reads no block either; re-reading the
            // inode from the device to answer a stat put a metadata-cache
            // lookup, a 256-byte copy, a checksum verify and a parse on every
            // `stat`, and cost several times what the whole `openat` costs.
            let raw = d.raw_flags.load(core::sync::atomic::Ordering::Relaxed);
            let (a, mask) = crate::inode::flags::statx_attributes(raw);
            k.attributes |= a;
            k.attributes_mask |= mask;
            // Request-gated, and only for a regular file: resolving the pair
            // means consulting the device, so an unasked-for stat must not pay
            // it and must not report a fabricated alignment either.
            if request_mask & vfs::getattr::STATX_DIOALIGN != 0
                && inode.file_type() == vfs::FileType::Regular
            {
                let (m, o) = crate::inode::dio::dio_alignment(1, d.st.mount.dev.block_size());
                k.dio_mem_align = m;
                k.dio_offset_align = o;
                k.result_mask |= vfs::getattr::STATX_DIOALIGN;
            }
        }
        k
    }

    fn setattr(&self, inode: &Inode, idmap: &vfs::idmap::Idmap, ia: &vfs::Iattr) -> KResult<()> {
        crate::rootfs::inode::meta::ext4_setattr(inode, idmap, ia)
    }

    /// `ext4_update_time` — apply the timestamp to the in-core inode and stage
    /// one metadata copy for this dirty burst. Linux's ext4 `->update_time` is
    /// not a per-write journal commit; the current value is forced by
    /// `ext4_sync_file` before it waits for the transaction.
    /// # C: O(1) + one staged inode write per dirty burst
    fn update_time(&self, inode: &Inode, now: vfs::Timespec64, flags: u32) -> KResult<()> {
        vfs::generic_update_time(inode, now, flags)?;
        if let Some(d) = inode.private::<Ext4FileData>() {
            if !d.timestamp_staged.swap(true, core::sync::atomic::Ordering::AcqRel) {
                if let Err(e) = d.st.mount.persist_inode_meta(
                    d.ino, inode.i_mode(), inode.uid().unwrap_or(0), inode.gid().unwrap_or(0),
                    inode.atime().unwrap_or(vfs::Timespec64::ZERO),
                    inode.mtime().unwrap_or(vfs::Timespec64::ZERO),
                    inode.ctime().unwrap_or(vfs::Timespec64::ZERO),
                ) {
                    d.timestamp_staged.store(false, core::sync::atomic::Ordering::Release);
                    return Err(fs_err(&d.st, e));
                }
            }
        }
        Ok(())
    }

    /// `FS_IOC_GETFLAGS` / `FS_IOC_SETFLAGS` (chattr/lsattr) — read/write the
    /// on-disk `i_flags`. # C: O(1) [+ 1 journaled write on set]
    fn fileattr_get(&self, inode: &Inode) -> KResult<vfs::FileAttr> {
        crate::rootfs::inode::meta::ext4_fileattr_get(inode)
    }
    fn fileattr_set(&self, inode: &Inode, fa: &vfs::FileAttr) -> KResult<()> {
        crate::rootfs::inode::meta::ext4_fileattr_set(inode, fa)
    }

    /// `ext4_fiemap` (`FS_IOC_FIEMAP`, filefrag/backup/dedup tools): report the
    /// file's physical extents intersecting `[start, start+len)` as byte-unit
    /// `FiemapExtent`s. Reuses the leaf-extent walk; an unwritten (fallocated)
    /// extent is flagged `FIEMAP_EXTENT_UNWRITTEN`, and the final extent of the
    /// file carries `FIEMAP_EXTENT_LAST` (Linux `EXT4_FIEMAP` semantics). `emit`
    /// returning false (user array full) stops the walk. # C: O(N_extents)
    fn fiemap(&self, inode: &Inode, start: u64, len: u64,
              emit: &mut dyn FnMut(vfs::FiemapExtent) -> bool) -> KResult<()> {
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        let bs = d.st.mount.sb.block_size.max(1) as u64;
        let runs = d.st.mount.extent_map(d.ino).map_err(|e| fs_err(&d.st, e))?;
        let range_end = start.saturating_add(len);
        let last_idx = runs.len().wrapping_sub(1);
        for (idx, &(rlog, rphys, rlen, unwritten)) in runs.iter().enumerate() {
            let logical = rlog as u64 * bs;
            let length  = rlen as u64 * bs;
            let ext_end = logical.saturating_add(length);
            // Report any extent whose byte span intersects the requested range;
            // extents are reported whole (Linux does not split at the boundary).
            if ext_end <= start || logical >= range_end { continue; }
            let mut flags = 0u32;
            if unwritten { flags |= vfs::inode::FIEMAP_EXTENT_UNWRITTEN; }
            if idx == last_idx { flags |= vfs::inode::FIEMAP_EXTENT_LAST; }
            if !emit(vfs::FiemapExtent { logical, physical: rphys * bs, length, flags }) {
                break;
            }
        }
        Ok(())
    }

    fn getxattr(&self, inode: &Inode, name: &str) -> Result<Vec<u8>, vfs::XattrError> {
        get_inode_xattr(inode, name)
    }

    fn setxattr(&self, inode: &Inode, name: &str, value: Vec<u8>, create: bool, replace: bool)
        -> Result<(), vfs::XattrError>
    {
        set_inode_xattr(inode, name, value, create, replace)
    }

    fn removexattr(&self, inode: &Inode, name: &str) -> Result<(), vfs::XattrError> {
        remove_inode_xattr(inode, name)
    }

    fn listxattr(&self, inode: &Inode) -> Result<Vec<String>, vfs::XattrError> {
        crate::rootfs::inode::data::list_inode_xattrs(inode)
    }
}
