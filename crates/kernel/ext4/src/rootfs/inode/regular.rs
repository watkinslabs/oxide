use alloc::sync::Arc;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use vfs::file_ops::{FileIoctlCmd, FileIoctlReply, FileOps, HoleOrData};
use vfs::inode::InodeBuilder;
use vfs::inode_ops::{InodeOps, mk_mode};
use vfs::mapping::AddressSpaceOps;
use vfs::{FileType, Inode, InodeRef, KResult, VfsError};
use super::data::{Ext4FileData, get_inode_xattr, remove_inode_xattr, set_inode_xattr};
use super::ids::ext4_wrap_ino;
use super::super::state::RootfsState;

/// `ext4_sync_file` — the shared body of the
/// `f_op->fsync` slot that ext4 installs on BOTH its regular-file and its
/// directory operations. Commits the journal transaction carrying this inode
/// and flushes the OWNING mount's device.
///
/// Deliberately NOT `super_operations->sync_fs`: that is the whole-mount pass
/// behind `sync(2)`/`syncfs(2)`, which additionally writes back every dirty
/// page on the filesystem. Routing `fsync` through it makes every call cost a
/// full `syncfs` — the regression this exists to close. Resolving the mount
/// from the inode's own `i_private` (rather than the rootfs-only helper) is
/// also what makes a file on a NON-root ext4 mount genuinely durable.
/// # C: O(journal tx)
pub(crate) fn ext4_sync_file(inode: &Inode, datasync: bool) -> KResult<()> {
    let Some((st, _ino)) = super::data::ext4_state_of(inode) else {
        return Ok(()); // not an ext4-backed inode: nothing of ours to commit
    };
    if let Some(d) = inode.private::<Ext4FileData>() {
        d.st.mount.persist_inode_meta(
            d.ino, inode.i_mode(), inode.uid().unwrap_or(0), inode.gid().unwrap_or(0),
            inode.atime().unwrap_or(vfs::Timespec64::ZERO),
            inode.mtime().unwrap_or(vfs::Timespec64::ZERO),
            inode.ctime().unwrap_or(vfs::Timespec64::ZERO),
        ).map_err(|e| fs_err(&d.st, e))?;
    }
    // Directory fsync forces the running transaction: directory-entry
    // buffers need not have updated the directory inode's own sync tid.
    let regular = inode.file_type() == FileType::Regular;
    st.mount.commit_batch_for(regular.then_some((_ino, datasync)),
        !regular && st.mount.sb.journal_inum == 0).map_err(|e| fs_err(&st, e))?;
    if let Some(d) = inode.private::<Ext4FileData>() {
        d.timestamp_staged.store(false, core::sync::atomic::Ordering::Release);
    }
    Ok(())
}

/// Announce a filesystem error and map it to the caller's errno
/// (`rootfs::fserror::report`), for the sites that hold the owning mount state.
/// # C: O(1) + subscribers
pub(crate) fn fs_err(st: &crate::rootfs::RootfsState, e: crate::MountError) -> vfs::VfsError {
    crate::rootfs::fserror::report(st, e)
}

pub(crate) fn vfs_error_from_mount(e: crate::MountError) -> vfs::VfsError {
    match e {
        // A directory with no free dirent slot whose block growth path isn't
        // wired is an out-of-space condition, not an I/O error (Linux ext4 grows
        // the dir; where we can't, ENOSPC is the honest errno — blanket EIO here
        // hid the real cause of the boot's `mkdir /run/udev`/`/var/log/journal`).
        crate::MountError::NoSpace | crate::MountError::DirFull => vfs::VfsError::Enospc,
        crate::MountError::NotDir => vfs::VfsError::Enotdir,
        crate::MountError::Inode(crate::InodeError::BadLen) => vfs::VfsError::Einval,
        crate::MountError::NotFound => vfs::VfsError::Eopnotsupp,
        crate::MountError::DepthUnsupported | crate::MountError::ExtentTreeFull
            | crate::MountError::NotExtents => vfs::VfsError::Eopnotsupp,
        e @ (crate::MountError::CorruptExtentTree | crate::MountError::BadChecksum) => {
            #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
            crate::rootfs::fserror::log_eio(b"file", &e);
            let _ = e;
            vfs::VfsError::Eio
        }
        crate::MountError::UnsupportedFeature => vfs::VfsError::Einval,
        crate::MountError::Quota(e) => e,
        other => {
            #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
            crate::rootfs::fserror::log_eio(b"file", &other);
            let _ = other;
            vfs::VfsError::Eio
        }
    }
}

/// `inode_operations` for a regular ext4 file: metadata + truncate /
/// fallocate. Namespace ops (lookup/...) stay the trait default. Shared
/// (ZST) across every file inode. # C: O(1)
pub(crate) struct Ext4RegInodeOps;

/// `bmap` reports zero for an unmapped logical filesystem block.
const BMAP_HOLE: u64 = 0;

impl InodeOps for Ext4RegInodeOps {
    fn swapfile_backing(&self, inode: &InodeRef)
        -> KResult<Option<alloc::sync::Arc<dyn core::any::Any + Send + Sync>>> {
        let backing = super::super::swapfile::swapfile_backing(inode)?;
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
        d.wait_dio();
        // SAFETY: truncate runs in process context and holds no spinlock; the
        // invalidate semaphore may sleep while an mmap/cache reader drains.
        let _invalidate = unsafe { d.frames.invalidate_lock.write() };
        d.frames.invalidate_inode_cache();
        d.st.mount.truncate_inode(d.ino, len).map_err(|e| fs_err(&d.st, e))?;
        d.frames.invalidate_range(len & !(4095u64), u64::MAX);
        d.refresh_inode_usage(inode);
        Ok(())
    }

    /// `ext4_fallocate` — mode dispatch lives in `fallocate.rs`; this slot adds
    /// the `file_modified` timestamp stamp Linux runs before the extent work.
    /// The allocation mutates the file even under KEEP_SIZE, so mtime + ctime
    /// advance regardless of whether `i_size` moved. # C: O(len/blocksize)
    fn fallocate(&self, inode: &Inode, mode: u32, off: u64, len: u64) -> KResult<()> {
        super::fallocate::ext4_fallocate(inode, mode, off, len)?;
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
    fn getattr(&self, inode: &Inode, idmap: &vfs::idmap::Idmap,
               request_mask: u32, query_flags: u32) -> vfs::getattr::Kstat
    {
        let _ = query_flags; // a local filesystem's attributes are always current
        let mut k = vfs::getattr::generic_fillattr(inode, idmap);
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
        super::meta::ext4_setattr(inode, idmap, ia)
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
        super::meta::ext4_fileattr_get(inode)
    }
    fn fileattr_set(&self, inode: &Inode, fa: &vfs::FileAttr) -> KResult<()> {
        super::meta::ext4_fileattr_set(inode, fa)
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
        super::data::list_inode_xattrs(inode)
    }
}

/// `file_operations` for a regular ext4 file: read/write through the
/// owning mount's device + page cache. Shared (ZST). # C: O(1)
pub(crate) struct Ext4RegFileOps;

impl FileOps for Ext4RegFileOps {
    fn mmap_dax_frame(&self, inode: &Inode, off: u64) -> Option<u64> {
        super::dax::mmap_frame(inode, off)
    }

    fn mmap_page_mkwrite(&self, inode: &InodeRef, off: u64) -> KResult<()> {
        if inode.i_flags() & vfs::inode::S_IMMUTABLE != 0 { return Err(VfsError::Eperm); }
        vfs::inode_times::file_update_time(inode);
        if inode.i_flags() & vfs::inode::S_DAX != 0 {
            return super::dax::page_mkwrite(inode, off);
        }
        inode.i_mapping().map_or(Ok(()), |m| m.page_mkwrite(inode, off))
    }
    /// `FMODE_CAN_ODIRECT`: ordinary extent and legacy-indirect regular files
    /// share the synchronous mapping owner. Inline data and journal-data files
    /// remain excluded, matching Linux's `ext4_dio_alignment()` contract.
    fn can_odirect(&self, inode: &Inode) -> bool {
        inode.private::<Ext4FileData>().is_some_and(|d| {
            let flags = d.raw_flags.load(Ordering::Acquire);
            dio_inode_supported(flags)
                && !d.st.mount.inode_data_mode(inode.i_mode(), flags).journals_data()
        })
    }

    fn direct_io_alignment(&self, file: &vfs::File) -> usize {
        file.inode().private::<Ext4FileData>().map_or(0, |d| d.st.mount.dev.block_size() as usize)
    }

    /// Extent/device direct read, after draining overlapping buffered writes.
    fn direct_read_file(&self, file: &vfs::File, off: u64, buf: &mut [u8])
        -> Option<KResult<usize>>
    {
        let d = file.inode().private_arc::<Ext4FileData>()?;
        // SAFETY: synchronous I/O admission may sleep before taking inode or page locks.
        let _admit = unsafe { d.dio_admission.read() };
        if !self.can_odirect(file.inode()) { return None; }
        let _dio = d.begin_dio();
        // SAFETY: direct read runs in process context and holds no spinlock;
        // the Linux-shaped invalidate semaphore may sleep under contention.
        let _invalidate = unsafe { d.frames.invalidate_lock.read() };
        let end = match off.checked_add(buf.len() as u64) {
            Some(end) => end,
            None => return Some(Err(VfsError::Einval)),
        };
        if d.frames.writeback_range(off, end).is_err() {
            return Some(Err(VfsError::Eio));
        }
        let _inode_lock = if d.st.mount.behaviour().dio_read_nolock_enabled() {
            None
        } else {
            Some(file.inode().inode_lock_shared())
        };
        let inode = match d.st.mount.read_inode(d.ino) {
            Ok(inode) => inode,
            Err(e) => return Some(Err(fs_err(&d.st, e))),
        };
        Some(d.st.mount.direct_read(&inode, off, buf).map_err(|e| fs_err(&d.st, e)))
    }

    /// Flush buffered data, write through ext4 allocation/device ownership,
    /// then perform Linux's best-effort direct-I/O cache invalidation.
    fn direct_write_file(&self, file: &vfs::File, off: u64, buf: &[u8])
        -> Option<KResult<usize>>
    {
        let d = file.inode().private_arc::<Ext4FileData>()?;
        // SAFETY: synchronous I/O admission may sleep before taking inode or page locks.
        let _admit = unsafe { d.dio_admission.read() };
        if !self.can_odirect(file.inode()) { return None; }
        let _mutation = match d.begin_swap_mutation(file.inode()) {
            Ok(m) => m,
            Err(e) => return Some(Err(e)),
        };
        d.wait_dio();
        let _dio = d.begin_dio();
        let _inode_lock = file.inode().inode_lock();
        // SAFETY: direct write runs in process context and holds no spinlock;
        // the Linux-shaped invalidate semaphore may sleep under contention.
        let _invalidate = unsafe { d.frames.invalidate_lock.write() };
        let end = match off.checked_add(buf.len() as u64) {
            Some(end) => end,
            None => return Some(Err(VfsError::Einval)),
        };
        if d.frames.writeback_range(off, end).is_err() {
            return Some(Err(VfsError::Eio));
        }
        let result = d.st.mount.direct_write(d.ino, off, buf)
            .map_err(|e| fs_err(&d.st, e));
        if result.is_ok() {
            let page_start = off & !(hal::PAGE_SIZE_BYTES - 1);
            let page_end = end.saturating_add(hal::PAGE_SIZE_BYTES - 1)
                & !(hal::PAGE_SIZE_BYTES - 1);
            let first = page_start / hal::PAGE_SIZE_BYTES;
            let last = page_end.saturating_sub(1) / hal::PAGE_SIZE_BYTES;
            if first <= last { d.frames.try_invalidate_pages(first, last); }
            d.refresh_inode_usage(file.inode());
        }
        Some(result)
    }

    /// Linux drops unused inode preallocation when the final writable file
    /// description closes. `File::Drop` calls this before releasing its own
    /// write reference, so `i_writecount == 1` identifies the last writer.
    /// # C: O(PA blocks)
    fn on_release_file(&self, file: &vfs::File) {
        if !file.holds_write_ref() || file.inode().writecount() != 1 { return; }
        let Some(d) = file.inode().private::<Ext4FileData>() else { return; };
        let _ = d.st.mount.release_inode_prealloc(d.ino);
    }

    /// `ext4_sync_file` — the `f_op->fsync` slot.
    /// Commits the journal transaction carrying THIS inode and flushes the
    /// owning mount's device, so the file's data and the metadata reaching it
    /// are on disk when `fsync(2)` returns.
    ///
    /// Deliberately NOT `super_operations->sync_fs`: that is the whole-mount
    /// pass behind `sync(2)`/`syncfs(2)` and additionally writes back every
    /// dirty page on the filesystem. Routing `fsync` through it makes each call
    /// cost a full `syncfs` — the regression this override exists to close.
    /// Resolving the mount from the inode's own `i_private` (not the rootfs
    /// helper) keeps a file on a NON-root ext4 mount genuinely durable.
    /// # C: O(journal tx)
    fn fsync(&self, file: &vfs::File, datasync: bool) -> KResult<()> {
        ext4_sync_file(file.inode(), datasync)
    }

    fn iopoll(&self, file: &vfs::File) -> Option<usize> { super::dio::poll(file) }

    fn can_iopoll(&self, file: &vfs::File) -> bool { super::dio::can_poll(file) }

    fn submit_direct(&self, file: &vfs::File, io: vfs::file_ops::DirectIo)
        -> vfs::file_ops::DirectSubmit
    { super::dio::submit(file, io) }

    fn unlocked_ioctl(
        &self,
        file: &vfs::File,
        idmap: &vfs::idmap::Idmap,
        cred: &vfs::Cred,
        cmd: FileIoctlCmd,
    ) -> KResult<FileIoctlReply> {
        match cmd {
            FileIoctlCmd::GetVersion =>
                Ok(FileIoctlReply::U32(super::meta::ext4_getversion(file.inode())?)),
            FileIoctlCmd::SetVersionPrepare => {
                super::meta::ext4_setversion_prepare(file.inode(), idmap, cred)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::SetVersion(gen) => {
                super::meta::ext4_setversion(file.inode(), gen)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::GetFsLabel =>
                Ok(FileIoctlReply::Label(super::meta::ext4_getfslabel(file.inode())?)),
            FileIoctlCmd::SetFsLabelPrepare(cap) => {
                super::meta::ext4_setfslabel_prepare(cap)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::SetFsLabel(label) => {
                super::meta::ext4_setfslabel(file.inode(), label)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::FitTrimPrepare(cap) => {
                super::meta::ext4_fitrim_prepare(cap)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::FitTrim { start, len, minlen } => {
                super::meta::ext4_fitrim(start, len, minlen)?;
                Ok(FileIoctlReply::Done)
            }
            _ => Err(VfsError::Enotty),
        }
    }

    fn read(&self, inode: &Inode, off: u64, buf: &mut [u8]) -> KResult<usize> {
        if inode.i_flags() & vfs::inode::S_DAX != 0 { return super::dax::read(inode, off, buf); }
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        // SAFETY: buffered reads may sleep here before taking any frame lock.
        let _invalidate = unsafe { d.frames.invalidate_lock.read() };
        d.frames.read_framed(off, buf)
    }

    fn write(&self, inode: &Inode, off: u64, buf: &[u8]) -> KResult<usize> {
        if inode.i_flags() & vfs::inode::S_DAX != 0 { return super::dax::write(inode, off, buf); }
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        let _mutation = d.begin_swap_mutation(inode)?;
        // SAFETY: buffered writes may sleep here before reserving or dirtying a page.
        let _invalidate = unsafe { d.frames.invalidate_lock.read() };
        let behaviour = d.st.mount.behaviour();
        if !behaviour.delalloc || behaviour.data == crate::mount_opts::DataMode::Journal {
            // Nodelalloc and data=journal can change the on-disk extent tree
            // before the buffered bytes land. Invalidate that fill snapshot
            // at the mutation boundary. Plain delayed allocation changes
            // only the in-core page cache and keeps the cached inode valid,
            // matching Linux's single in-core inode authority.
            d.frames.invalidate_inode_cache();
            d.st.mount.prepare_nodelalloc(d.ino, off, buf.len()).map_err(|e| fs_err(&d.st, e))?;
        }
        // Linux buffered write: land bytes in the one inode frame store and
        // return; disk I/O is deferred to writeback (fsync/msync/sync/drop).
        d.frames.write_buffered(off, buf)?;
        let end = off.saturating_add(buf.len() as u64);
        super::data::publish_size_max(inode, end);
        // Delayed-allocation buffered writes change the in-core page cache and
        // i_size only. Linux's ext4 buffered path does not reread the inode
        // table before returning; writeback owns the later extent publication.
        // Keep the refresh for modes that allocate/modify extents before the
        // data page is written, where i_blocks and the fill snapshot really do
        // change during this call.
        if !behaviour.delalloc || behaviour.data == crate::mount_opts::DataMode::Journal {
            if let Ok(mut i) = d.st.mount.read_inode(d.ino) {
                i.size = i.size.max(d.size_hint.load(Ordering::Acquire));
                d.frames.refresh_inode_cache(i);
                inode.set_blocks(i.i_blocks as u64);
            }
        }
        Ok(buf.len())
    }

    fn seek_hole_data(&self, inode: &Inode, offset: u64, which: HoleOrData) -> KResult<u64> {
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        let i = d.st.mount.read_inode(d.ino).map_err(|_| VfsError::Eio)?;
        let size = i.size;
        if offset >= size { return Err(VfsError::Enxio); }
        let bs = d.st.mount.sb.block_size.max(1) as u64;
        let runs = d.st.mount.collect_leaf_extents(&i.i_block).map_err(|_| VfsError::Eio)?;
        seek_in_runs(&runs, bs, size, offset, which)
    }
}

/// Linux falls back from DIO for layouts whose bytes need a transform or a
/// verification layer. Ordinary extent and indirect mappings have no such
/// transform; inline, encrypted, and fs-verity data do not have owners here.
/// Keep this predicate separate from the mount policy so the format admission
/// cannot accidentally drift from the DIO mapping owner.
fn dio_inode_supported(flags: u32) -> bool {
    flags & (crate::inode::EXT4_INLINE_DATA_FL
        | crate::inode::flags::EXT4_ENCRYPT_FL
        | crate::inode::flags::EXT4_VERITY_FL) == 0
}

/// Pure SEEK_HOLE/SEEK_DATA boundary resolver over a file's data runs.
/// `runs` are `(first_logical_block, len_blocks)` ASCENDING by start block,
/// non-overlapping; gaps between runs (and the region after the last run, up
/// to `size`) are holes. `bs` = block size, `size` = i_size (bytes), `offset`
/// = scan-start byte (caller guarantees `offset < size`). Mirrors Linux
/// `ext4_seek_data`/`ext4_seek_hole` semantics. # C: O(N_runs)
fn seek_in_runs(runs: &[(u32, u32)], bs: u64, size: u64, offset: u64, which: HoleOrData)
    -> KResult<u64>
{
    let b = offset / bs;
    let contains = |blk: u64| runs.iter().any(|&(s, l)| blk >= s as u64 && blk < s as u64 + l as u64);
    match which {
        HoleOrData::Data => {
            if contains(b) { return Ok(offset); }
            for &(s, _l) in runs {
                if (s as u64) > b {
                    let byte = (s as u64) * bs;
                    return if byte < size { Ok(byte) } else { Err(VfsError::Enxio) };
                }
            }
            Err(VfsError::Enxio)
        }
        HoleOrData::Hole => {
            if !contains(b) { return Ok(offset); }
            let mut chain_end: Option<u64> = None;
            for &(s, l) in runs {
                let start = s as u64;
                let end = start + l as u64;
                match chain_end {
                    None => { if b >= start && b < end { chain_end = Some(end); } }
                    Some(ce) => {
                        if start == ce { chain_end = Some(end); }
                        else if start > ce { break; }
                    }
                }
            }
            let hole_byte = chain_end.map(|e| e * bs).unwrap_or(offset);
            Ok(hole_byte.min(size))
        }
    }
}

/// ext4 file `address_space` (`i_mapping`) routes every data operation through
/// the one inode-owned frame store. # C: O(1)
pub(crate) struct Ext4FileMapping { pub(crate) data: Arc<Ext4FileData> }

impl AddressSpaceOps for Ext4FileMapping {
    fn shared_frame(&self, off: u64) -> KResult<Option<vfs::SharedFrame>> {
        // SAFETY: mmap fault handling runs in process context and holds no
        // spinlock while acquiring the sleeping invalidate semaphore.
        let _invalidate = unsafe { self.data.frames.invalidate_lock.read() };
        self.data.frames.shared_frame(off)
    }

    fn fault_around_frame(&self, off: u64) -> KResult<Option<vfs::SharedFrame>> {
        // SAFETY: fault-around runs in process context and holds no spinlock;
        // this acquire may sleep behind an extent invalidation.
        let _invalidate = unsafe { self.data.frames.invalidate_lock.read() };
        self.data.frames.fault_around_frame(off)
    }

    fn page_mkwrite(&self, inode: &InodeRef, off: u64) -> KResult<()> {
        // Linux dirties a medium-backed page in page_mkwrite, not in the
        // read-side shared-frame lookup. This is the sole owner for a
        // buffered MAP_SHARED write fault.
        let _invalidate = unsafe { self.data.frames.invalidate_lock.read() };
        self.data.frames.page_mkwrite(inode, off)
    }

    fn read_at(&self, off: u64, dst: &mut [u8]) -> KResult<usize> {
        // SAFETY: buffered file reads run in process context and hold no
        // spinlock while acquiring the sleeping invalidate semaphore.
        let _invalidate = unsafe { self.data.frames.invalidate_lock.read() };
        self.data.frames.read_framed(off, dst)
    }

    fn writeback(&self) -> Result<(), ()> { self.data.frames.writeback() }

    fn writeback_range(&self, start: u64, end: u64) -> Result<(), ()> {
        self.data.frames.writeback_range(start, end)
    }

    /// Backend half of an `fsync` reached without an open description
    /// (`msync(MS_SYNC)`): the SAME journal commit + device barrier
    /// `ext4_sync_file` performs for `f_op->fsync`, so the two routes to
    /// durability cannot diverge. # C: O(journal tx)
    fn sync_backing(&self) -> Result<(), ()> {
        self.data.st.mount.commit_batch_for(Some((self.data.ino, true)), false)
            .map(|_| ()).map_err(|_| ())
    }

    fn mincore_page(&self, off: u64) -> bool { self.data.frames.mincore_page(off) }

    fn cachestat(&self, range: vfs::CachestatRange) -> vfs::CachestatCounts {
        self.data.frames.cachestat(range)
    }

    /// One coalesced device read per window instead of the generic
    /// page-at-a-time loop: a contiguous file maps to one physical run, so the
    /// caller's whole readahead window is a single block request.
    fn readahead(&self, start: u64, nr_pages: u64) {
        self.data.frames.readahead(start, nr_pages);
    }

    fn invalidate_range(&self, start: u64, end: u64) -> usize {
        // SAFETY: truncate invalidation runs in process context and holds no
        // spinlock while taking the sleeping exclusive semaphore.
        let _invalidate = unsafe { self.data.frames.invalidate_lock.write() };
        self.data.frames.invalidate_range(start, end)
    }

    fn try_invalidate_pages(&self, start_idx: u64, end_idx: u64) -> usize {
        self.data.frames.try_invalidate_pages(start_idx, end_idx)
    }

    fn size(&self) -> u64 { self.data.size_hint.load(Ordering::Acquire) }
}

/// Build a regular-file `vfs::Inode` for ext4 inode `ino`. `mode`/`size`/
/// `nlink`/`times` are the captured on-disk metadata (read by the caller before
/// the `iget` build closure). # C: O(1)
/// `blocks` is `i_blocks` from the caller's already-read (or just-written)
/// on-disk inode. Re-reading the slot here to fetch it made every instantiation
/// a second inode-table read whose failure silently reported `st_blocks = 0`.
pub(crate) fn build_file_inode(st: Arc<RootfsState>, ino: u32, mode: u16, size: u64, nlink: u32,
    uid: u32, gid: u32, projid: u32, times: crate::timestamp::InodeTimes, blocks: u64,
    generation: u32, _raw_flags: u32) -> InodeRef
{
    let dax = st.mount.inode_dax_enabled(mode, _raw_flags);
    let frames = st.frame_store(ino, generation, size);
    let data = Arc::new(Ext4FileData { st, ino,
        dio_admission: sched::rwsem::RwSem::new(()),
        raw_flags: core::sync::atomic::AtomicU32::new(_raw_flags), size_hint: AtomicU64::new(size),
        timestamp_staged: core::sync::atomic::AtomicBool::new(false), frames,
        swap_mutations: Arc::new(AtomicU64::new(0)), swap_wait: sched::live::WaitList::new(),
        dio_count: AtomicU64::new(0), dio_wait: sched::live::WaitList::new(),
        dio_queue: sync::Spinlock::new(Vec::new()),
        xattrs: super::data::Ext4XattrState::new() });
    let mapping: Arc<dyn AddressSpaceOps> = Arc::new(Ext4FileMapping { data: data.clone() });
    let weak_sb = data.st.sb.lock().clone();
    let xattrs = vfs::SimpleXattrs::new();
    let mut b = InodeBuilder::new(ext4_wrap_ino(ino), mk_mode(FileType::Regular, mode & 0o7777),
                      Arc::new(Ext4RegInodeOps), Arc::new(Ext4RegFileOps))
        .sb(weak_sb)
        .size(size)
        .blocks(blocks)
        .nlink(nlink)
        .owner(uid, gid)
        .projid(projid)
        .i_flags(if dax { vfs::inode::S_DAX } else { 0 })
        .generation(generation)
        .times(times.atime, times.mtime, times.ctime)
        .mapping(mapping)
        .xattrs(xattrs)
        .private(data);
    // Absent `i_crtime` ⇒ no STATX_BTIME (Linux `ext4_getattr`).
    if let Some(bt) = times.btime { b = b.btime(bt); }
    b.build()
}

#[cfg(test)]
#[path = "regular_tests.rs"]
mod tests;
