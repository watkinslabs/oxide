use core::sync::atomic::Ordering;
use vfs::file_ops::{FileIoctlCmd, FileIoctlReply, FileOps, FsmapRecord,
    FsmapRequest, FsmapSummary, HoleOrData};
use vfs::{Inode, InodeRef, KResult, ReadDestination, VfsError, WriteSource};
use crate::rootfs::inode::data::Ext4FileData;
use super::limits;
use super::sync_file::{fs_err, ext4_sync_file};

/// `file_operations` for a regular ext4 file: read/write through the
/// owning mount's device + page cache. Shared (ZST). # C: O(1)
pub(crate) struct Ext4RegFileOps;

fn operational(data: &Ext4FileData) -> KResult<()> {
    if data.st.mount.is_forced_shutdown() { Err(VfsError::Eio) } else { Ok(()) }
}

impl FileOps for Ext4RegFileOps {
    fn getfsmap(&self, file: &vfs::File, request: &FsmapRequest,
        emit: &mut dyn FnMut(FsmapRecord) -> KResult<bool>) -> KResult<FsmapSummary>
    {
        crate::rootfs::fsmap::getfsmap(file, request, emit)
    }

    fn move_extents(&self, orig: &vfs::File, donor: &vfs::File,
        request: vfs::MoveExtentRequest) -> vfs::MoveExtentOutcome
    { crate::rootfs::inode::move_extent::move_extents(orig, donor, request) }

    /// Require the data key and enforce the parent/child policy boundary. # C: xattr I/O + key setup
    fn on_open_file(&self, file: &vfs::File) -> KResult<()> {
        operational(file.inode().private::<Ext4FileData>().ok_or(VfsError::Eio)?)?;
        crate::rootfs::inode::crypt::require_key(file.inode())?;
        if let Some(parent) = file.dentry().parent().and_then(|d| d.inode()) {
            if !crate::rootfs::inode::crypt::permitted(&parent, file.inode())? {
                return Err(VfsError::Eperm);
            }
        }
        crate::rootfs::inode::verity::on_open(file)
    }

    fn mmap_dax_frame(&self, inode: &Inode, off: u64) -> Option<u64> {
        crate::rootfs::inode::dax::mmap_frame(inode, off)
    }

    fn mmap_page_mkwrite(&self, inode: &InodeRef, off: u64) -> KResult<()> {
        operational(inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?)?;
        if inode.i_flags() & vfs::inode::S_VERITY != 0 { return Err(VfsError::Eperm); }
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
        if inode.i_flags() & vfs::inode::S_ENCRYPTED != 0
            && !inode.crypt_info_as::<fscrypt::Info>().is_some_and(|info| info.uses_inline_crypto()) {
            return false;
        }
        inode.private::<Ext4FileData>().is_some_and(|d| {
            let flags = d.raw_flags.load(Ordering::Acquire);
            dio_inode_supported(flags)
                && !d.st.mount.inode_data_mode(inode.i_mode(), flags).journals_data()
        })
    }

    fn can_atomic_write(&self, inode: &Inode) -> bool {
        crate::rootfs::inode::atomic::can_write(inode)
    }

    fn atomic_write_file(&self, file: &vfs::File, off: u64, buf: &[u8]) -> KResult<usize> {
        crate::rootfs::inode::atomic::write(file, off, buf)
    }

    fn direct_io_alignment(&self, file: &vfs::File) -> usize {
        file.inode().private::<Ext4FileData>().map_or(0, |d| {
            if file.inode().i_flags() & vfs::inode::S_ENCRYPTED != 0 {
                d.st.mount.sb.block_size as usize
            } else { d.st.mount.dev.block_size() as usize }
        })
    }

    /// Extent/device direct read, after draining overlapping buffered writes.
    fn direct_read_file(&self, file: &vfs::File, off: u64, buf: &mut [u8])
        -> Option<KResult<usize>>
    {
        let d = file.inode().private_arc::<Ext4FileData>()?;
        if let Err(error) = operational(&d) { return Some(Err(error)); }
        if file.inode().i_flags() & vfs::inode::S_VERITY != 0 {
            return Some(Err(VfsError::Eperm));
        }
        // SAFETY: synchronous I/O admission may sleep before taking inode or page locks.
        let _admit = unsafe { d.dio_admission.read() };
        if !self.can_odirect(file.inode()) { return None; }
        let crypt = match crate::rootfs::inode::crypt::require_key(file.inode()) {
            Ok(info) => info,
            Err(error) => return Some(Err(error)),
        };
        let _dio = d.begin_dio();
        let _inode_lock = if d.st.mount.behaviour().dio_read_nolock_enabled() {
            None
        } else {
            Some(file.inode().inode_lock_shared())
        };
        // SAFETY: direct read runs in process context and holds no spinlock;
        // the Linux-shaped invalidate semaphore may sleep under contention.
        let end = match off.checked_add(buf.len() as u64) {
            Some(end) => end,
            None => return Some(Err(VfsError::Einval)),
        };
        let _invalidate = match d.frames.lock_clean_range(off, end) {
            Ok(mapping) => mapping,
            Err(()) => return Some(Err(VfsError::Eio)),
        };
        let inode = match d.st.mount.read_inode(d.ino) {
            Ok(inode) => inode,
            Err(e) => return Some(Err(fs_err(&d.st, e))),
        };
        Some(d.st.mount.direct_read(&inode, off, buf, crypt.as_deref()).map_err(|e| fs_err(&d.st, e)))
    }

    /// Flush buffered data, write through ext4 allocation/device ownership,
    /// then perform Linux's best-effort direct-I/O cache invalidation.
    fn direct_write_file(&self, file: &vfs::File, off: u64, buf: &[u8])
        -> Option<KResult<usize>>
    {
        let d = file.inode().private_arc::<Ext4FileData>()?;
        if let Err(error) = operational(&d) { return Some(Err(error)); }
        let buf = match limits::write_limit(&d, off, buf.len()) {
            Ok(len) => &buf[..len],
            Err(error) => return Some(Err(error)),
        };
        // SAFETY: synchronous I/O admission may sleep before taking inode or page locks.
        let _admit = unsafe { d.dio_admission.read() };
        if !self.can_odirect(file.inode()) { return None; }
        let crypt = match crate::rootfs::inode::crypt::require_key(file.inode()) {
            Ok(info) => info,
            Err(error) => return Some(Err(error)),
        };
        let _mutation = match d.begin_swap_mutation(file.inode()) {
            Ok(m) => m,
            Err(e) => return Some(Err(e)),
        };
        d.wait_dio();
        let _dio = d.begin_dio();
        let _inode_lock = file.inode().inode_lock();
        // SAFETY: direct write runs in process context and holds no spinlock;
        // the Linux-shaped invalidate semaphore may sleep under contention.
        let end = match off.checked_add(buf.len() as u64) {
            Some(end) => end,
            None => return Some(Err(VfsError::Einval)),
        };
        let dev_bs = d.st.mount.dev.block_size() as u64;
        if dev_bs == 0 || off % dev_bs != 0 || buf.len() as u64 % dev_bs != 0 {
            return Some(Err(VfsError::Einval));
        }
        // Linux invalidates clean cache pages before submitting DIO.  If a
        // mapped/busy page cannot be detached, generic direct write returns
        // zero and retries through buffered I/O; issuing DIO first would leave
        // that resident page stale and corrupt the buffered view.
        let clean = match d.frames.lock_clean_range(off, end) {
            Ok(mapping) => mapping,
            Err(()) => return Some(Err(VfsError::Eio)),
        };
        if !d.frames.invalidate_clean_pages(off, end) { return None; }
        drop(clean);
        let write = || -> KResult<usize> {
            let mut done = 0;
            while done < buf.len() {
                let pos = off + done as u64;
                let limit = (buf.len() - done).min(crate::extent_rw::DATA_WRITE_CLUSTER_BYTES);
                let finish = pos + limit as u64;
                let write_chunk = || -> KResult<usize> {
                    let clean = d.frames.lock_clean_range(pos, finish).map_err(|_| VfsError::Eio)?;
                    if d.st.mount.direct_overwrite(d.ino, pos, &buf[done..done + limit], crypt.as_deref())
                        .map_err(|e| fs_err(&d.st, e))? {
                        invalidate_direct(&d, pos, finish);
                        return Ok(limit);
                    }
                    drop(clean);
                    let (length, handle, mapping, _activation) = d.frames.lock_write_window(pos, limit)
                        .map_err(|e| fs_err(&d.st, e))?;
                    if !d.frames.range_is_clean(pos, pos + length as u64) { return Ok(0); }
                    let result = d.st.mount.direct_write(d.ino, pos, &buf[done..done + length], crypt.as_deref());
                    if result.is_ok() { invalidate_direct(&d, pos, pos + length as u64); }
                    drop(mapping);
                    handle.finish(result).map_err(|e| fs_err(&d.st, e))
                };
                match write_chunk() {
                    Ok(n) => done += n,
                    Err(_) if done > 0 => break,
                    Err(e) => return Err(e),
                }
            }
            if done > 0 { d.refresh_inode_usage(file.inode()); }
            Ok(done)
        };
        Some(write())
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

    fn submit_direct(&self, file: &vfs::File, mut io: vfs::file_ops::DirectIo)
        -> vfs::file_ops::DirectSubmit
    {
        if io.write {
            let Some(data) = file.inode().private::<Ext4FileData>() else {
                return vfs::file_ops::DirectSubmit::Unsupported(io);
            };
            let len = match limits::write_limit(data, io.off, io.len()) {
                Ok(len) => len,
                Err(error) => return vfs::file_ops::DirectSubmit::Failed(error),
            };
            io.buf.truncate(len);
        }
        crate::rootfs::inode::dio::submit(file, io)
    }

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
            FileIoctlCmd::GetExt4FsUuid =>
                Ok(FileIoctlReply::Uuid(crate::rootfs::inode::meta::ext4_getfsuuid(file.inode())?)),
            FileIoctlCmd::SetExt4FsUuidPrepare(cap) => {
                crate::rootfs::inode::meta::ext4_setfsuuid_prepare(file.inode(), cap)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::SetExt4FsUuid(uuid) => {
                crate::rootfs::inode::meta::ext4_setfsuuid(file.inode(), uuid)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::GetExt4Tune =>
                Ok(FileIoctlReply::Ext4Tune(crate::rootfs::inode::tune::get(file.inode())?)),
            FileIoctlCmd::SetExt4TunePrepare(cap) => {
                crate::rootfs::inode::tune::prepare(cap)?; Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::ValidateExt4Tune(params) =>
                Ok(FileIoctlReply::Ext4Tune(crate::rootfs::inode::tune::validate(file.inode(), params)?)),
            FileIoctlCmd::SetExt4Tune(params) => {
                crate::rootfs::inode::tune::set(file.inode(), params)?; Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::SwapExt4Boot(cap) => {
                crate::rootfs::inode::swap_boot::swap(file, idmap, cred, cap)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::Ext4PrecacheExtents => {
                crate::rootfs::inode::control_ioctl::precache(file.inode())?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::Ext4ClearEsCache => {
                crate::rootfs::inode::control_ioctl::clear(file.inode(), idmap, cred)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::Ext4GetState => Ok(FileIoctlReply::U32(
                crate::rootfs::inode::control_ioctl::state(file.inode())?)),
            FileIoctlCmd::Ext4Shutdown { mode, cap_sys_admin } => {
                crate::rootfs::inode::control_ioctl::shutdown(file.inode(), mode, cap_sys_admin)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::Ext4Checkpoint { flags, cap_sys_admin } => {
                crate::rootfs::inode::control_ioctl::checkpoint(file.inode(), flags, cap_sys_admin)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::Ext4ResizePrepare { cap_sys_resource, reject_bigalloc } => {
                crate::rootfs::inode::control_ioctl::resize_prepare(
                    file.inode(), cap_sys_resource, reject_bigalloc)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::Ext4ResizeEnd => {
                crate::rootfs::inode::control_ioctl::resize_end(file.inode())?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::Ext4GroupExtend { blocks, cap_sys_resource } => {
                crate::rootfs::inode::control_ioctl::group_extend(
                    file.inode(), blocks, cap_sys_resource)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::Ext4GroupAdd { input, cap_sys_resource } => {
                crate::rootfs::inode::control_ioctl::group_add(
                    file.inode(), input, cap_sys_resource)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::Ext4ResizeFs { blocks, cap_sys_resource } => {
                crate::rootfs::inode::control_ioctl::resize_fs(
                    file.inode(), blocks, cap_sys_resource)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::EnableVerity(arg) => {
                crate::rootfs::inode::verity::enable(file, arg)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::MeasureVerity => {
                let (algorithm, digest) = crate::rootfs::inode::verity::measure(file.inode())?;
                Ok(FileIoctlReply::VerityDigest { algorithm, digest })
            }
            FileIoctlCmd::ReadVerityMetadata { kind, offset, length } =>
                Ok(FileIoctlReply::VerityMetadata(
                    crate::rootfs::inode::verity::read_metadata(
                        file.inode(), kind, offset, length)?)),
            FileIoctlCmd::FitTrimPrepare(cap) => {
                crate::rootfs::inode::meta::ext4_fitrim_prepare(file.inode(), cap)?;
                Ok(FileIoctlReply::Done)
            }
            FileIoctlCmd::FitTrim { start, len, minlen } => {
                Ok(FileIoctlReply::FitTrim(crate::rootfs::inode::meta::ext4_fitrim(
                    file.inode(), start, len, minlen)?))
            }
            _ => Err(VfsError::Enotty),
        }
    }

    fn read(&self, inode: &Inode, off: u64, buf: &mut [u8]) -> KResult<usize> {
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        operational(d)?;
        if inode.i_flags() & vfs::inode::S_DAX != 0 { return crate::rootfs::inode::dax::read(inode, off, buf); }
        // SAFETY: buffered reads may sleep here before taking any frame lock.
        let _invalidate = unsafe { d.frames.invalidate_lock.read() };
        d.frames.read_framed(off, buf)
    }

    fn read_destination_file(&self, file: &vfs::File, off: u64,
        destination: &mut dyn ReadDestination, len: usize, _nonblock: bool) -> KResult<usize> {
        let d = file.inode().private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        operational(d)?;
        if file.inode().i_flags() & vfs::inode::S_DAX != 0 {
            return vfs::file_ops::read_destination_file(self, file, off, destination, len, false);
        }
        // SAFETY: buffered reads may sleep here before taking any frame lock.
        let _invalidate = unsafe { d.frames.invalidate_lock.read() };
        d.frames.read_framed_destination(off, destination, len)
    }

    fn write(&self, inode: &Inode, off: u64, buf: &[u8]) -> KResult<usize> {
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        operational(d)?;
        if inode.i_flags() & vfs::inode::S_VERITY != 0 { return Err(VfsError::Eperm); }
        let buf = &buf[..limits::write_limit(d, off, buf.len())?];
        if inode.i_flags() & vfs::inode::S_DAX != 0 { return crate::rootfs::inode::dax::write(inode, off, buf); }
        let _mutation = d.begin_swap_mutation(inode)?;
        let mut written = 0;
        while written < buf.len() {
            let pos = off.checked_add(written as u64).ok_or(VfsError::Efbig)?;
            let capacity = d.st.mount.delayed_window();
            let rest = &buf[written..];
            let (result, length) = if capacity == 0 {
                let limit = rest.len().min(crate::extent_rw::DATA_WRITE_CLUSTER_BYTES);
                match d.frames.lock_write_window(pos, limit) {
                    Ok((length, handle, mapping, activation)) => {
                        let result = d.frames.write_buffered(inode, pos, &rest[..length], Some(&activation));
                        if let Ok(raw) = d.st.mount.read_inode(d.ino) { inode.set_blocks(raw.i_blocks); }
                        drop(mapping);
                        let published = handle.finish(Ok(())).map_err(|e| fs_err(&d.st, e));
                        (result.and_then(|n| published.map(|_| n)), length)
                    }
                    Err(error) => (Err(fs_err(&d.st, error)), limit),
                }
            } else {
                let length = rest.len().min(capacity.saturating_sub(pos % u64::from(d.st.mount.sb.block_size)) as usize);
                // SAFETY: delayed writes retain the extent root across page and quota admission.
                let _mapping = unsafe { d.frames.invalidate_lock.read() };
                (d.frames.write_buffered(inode, pos, &rest[..length], None), length)
            };
            match result {
                Ok(n) => { written += n; if n < length { break; } }
                Err(_) if written != 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(written)
    }

    fn write_source_file(&self, file: &vfs::File, off: u64,
        source: &mut dyn WriteSource, len: usize, nonblock: bool) -> KResult<usize>
    {
        let d = file.inode().private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        operational(d)?;
        if file.inode().i_flags() & vfs::inode::S_VERITY != 0 { return Err(VfsError::Eperm); }
        let len = limits::write_limit(d, off, len)?;
        if file.inode().i_flags() & vfs::inode::S_DAX != 0 {
            return vfs::file_ops::write_source_file(self, file, off, source, len, nonblock);
        }
        let mut written = 0usize;
        while written < len {
            let pos = off.checked_add(written as u64).ok_or(VfsError::Efbig)?;
            let capacity = d.st.mount.delayed_window();
            let left = len - written;
            let (result, window) = {
                let _mutation = d.begin_swap_mutation(file.inode())?;
                if capacity == 0 {
                    let limit = left.min(crate::extent_rw::DATA_WRITE_CLUSTER_BYTES);
                    match d.frames.lock_write_window(pos, limit) {
                        Ok((window, handle, mapping, activation)) => {
                            let result = d.frames.write_buffered_source(file.inode(), pos,
                                source, window, Some(&activation));
                            if let Ok(raw) = d.st.mount.read_inode(d.ino) {
                                file.inode().set_blocks(raw.i_blocks);
                            }
                            drop(mapping);
                            let published = handle.finish(Ok(())).map_err(|e| fs_err(&d.st, e));
                            (result.and_then(|outcome| published.map(|_| outcome)), window)
                        }
                        Err(error) => (Err(fs_err(&d.st, error)), limit),
                    }
                } else {
                    let window = left.min(capacity.saturating_sub(
                        pos % u64::from(d.st.mount.sb.block_size)) as usize);
                    // SAFETY: delayed writes retain the extent root across page and quota admission.
                    let _mapping = unsafe { d.frames.invalidate_lock.read() };
                    (d.frames.write_buffered_source(file.inode(), pos, source, window, None), window)
                }
            };
            match result {
                Ok(crate::rootfs::framecache::SourceWrite::Written(n)) => {
                    written += n;
                    if n < window { break; }
                }
                Ok(crate::rootfs::framecache::SourceWrite::Fault) => {
                    source.fault_in(window)?;
                }
                Err(_) if written != 0 => break,
                Err(error) => return Err(error),
            }
        }
        Ok(written)
    }

    fn seek_hole_data(&self, inode: &Inode, offset: u64, which: HoleOrData) -> KResult<u64> {
        let d = inode.private::<Ext4FileData>().ok_or(VfsError::Eio)?;
        d.frames.seek(offset, which)
    }
}

fn invalidate_direct(data: &Ext4FileData, start: u64, end: u64) {
    let first = start / hal::PAGE_SIZE_BYTES;
    let after = end.div_ceil(hal::PAGE_SIZE_BYTES);
    if first < after { data.frames.try_invalidate_pages(first, after - 1); }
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
