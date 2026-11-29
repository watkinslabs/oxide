use core::sync::atomic::Ordering;
use vfs::file_ops::{FileIoctlCmd, FileIoctlReply, FileOps, HoleOrData};
use vfs::{Inode, InodeRef, KResult, VfsError};
use crate::rootfs::inode::data::Ext4FileData;
use super::sync_file::{fs_err, ext4_sync_file};

/// `file_operations` for a regular ext4 file: read/write through the
/// owning mount's device + page cache. Shared (ZST). # C: O(1)
pub(crate) struct Ext4RegFileOps;

impl FileOps for Ext4RegFileOps {
    fn mmap_dax_frame(&self, inode: &Inode, off: u64) -> Option<u64> {
        crate::rootfs::inode::dax::mmap_frame(inode, off)
    }

    fn mmap_page_mkwrite(&self, inode: &InodeRef, off: u64) -> KResult<()> {
        if inode.i_flags() & vfs::inode::S_IMMUTABLE != 0 { return Err(VfsError::Eperm); }
        vfs::inode_times::file_update_time(inode);
        if inode.i_flags() & vfs::inode::S_DAX != 0 {
            return crate::rootfs::inode::dax::page_mkwrite(inode, off);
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

    fn iopoll(&self, file: &vfs::File) -> Option<usize> { crate::rootfs::inode::dio::poll(file) }

    fn can_iopoll(&self, file: &vfs::File) -> bool { crate::rootfs::inode::dio::can_poll(file) }

    fn submit_direct(&self, file: &vfs::File, io: vfs::file_ops::DirectIo)
        -> vfs::file_ops::DirectSubmit
    { crate::rootfs::inode::dio::submit(file, io) }

    fn unlocked_ioctl(
        &self,
        file: &vfs::File,
        idmap: &vfs::idmap::Idmap,
        cred: &vfs::Cred,
        cmd: FileIoctlCmd,
    ) -> KResult<FileIoctlReply> {
        match cmd {
            FileIoctlCmd::GetVersion =>
                Ok(FileIoctlReply::U32(crate::rootfs::inode::meta::ext4_getversion(file.inode())?)),
            FileIoctlCmd::SetVersionPrepare => {
                crate::rootfs::inode::meta::ext4_setversion_prepare(file.inode(), idmap, cred)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::SetVersion(gen) => {
                crate::rootfs::inode::meta::ext4_setversion(file.inode(), gen)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::GetFsLabel =>
                Ok(FileIoctlReply::Label(crate::rootfs::inode::meta::ext4_getfslabel(file.inode())?)),
            FileIoctlCmd::SetFsLabelPrepare(cap) => {
                crate::rootfs::inode::meta::ext4_setfslabel_prepare(cap)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::SetFsLabel(label) => {
                crate::rootfs::inode::meta::ext4_setfslabel(file.inode(), label)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::FitTrimPrepare(cap) => {
                crate::rootfs::inode::meta::ext4_fitrim_prepare(cap)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::FitTrim { start, len, minlen } => {
                crate::rootfs::inode::meta::ext4_fitrim(start, len, minlen)?;
                Ok(FileIoctlReply::Done)
            }
            _ => Err(VfsError::Enotty),
        }
    }

    fn read(&self, inode: &Inode, off: u64, buf: &mut [u8]) -> KResult<usize> {
        if inode.i_flags() & vfs::inode::S_DAX != 0 { return crate::rootfs::inode::dax::read(inode, off, buf); }
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        // SAFETY: buffered reads may sleep here before taking any frame lock.
        let _invalidate = unsafe { d.frames.invalidate_lock.read() };
        d.frames.read_framed(off, buf)
    }

    fn write(&self, inode: &Inode, off: u64, buf: &[u8]) -> KResult<usize> {
        if inode.i_flags() & vfs::inode::S_DAX != 0 { return crate::rootfs::inode::dax::write(inode, off, buf); }
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        let _mutation = d.begin_swap_mutation(inode)?;
        // SAFETY: buffered writes may sleep here before reserving or dirtying a page.
        let _invalidate = unsafe { d.frames.invalidate_lock.read() };
        let behaviour = d.st.mount.behaviour();
        let immediate = !behaviour.delalloc || behaviour.data == crate::mount_opts::DataMode::Journal;
        let written = d.frames.write_buffered(inode, off, buf, immediate)?;
        // Delayed-allocation buffered writes change the in-core page cache and
        // i_size only. Linux's ext4 buffered path does not reread the inode
        // table before returning; writeback owns the later extent publication.
        // Keep the refresh for modes that allocate/modify extents before the
        // data page is written, where i_blocks and the fill snapshot really do
        // change during this call.
        if immediate && written != 0 {
            if let Ok(mut i) = d.st.mount.read_inode(d.ino) {
                i.size = i.size.max(d.size_hint.load(Ordering::Acquire));
                d.frames.refresh_inode_cache(i);
                inode.set_blocks(i.i_blocks as u64);
            }
        }
        Ok(written)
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
pub(super) fn dio_inode_supported(flags: u32) -> bool {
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
pub(super) fn seek_in_runs(runs: &[(u32, u32)], bs: u64, size: u64, offset: u64, which: HoleOrData)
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
