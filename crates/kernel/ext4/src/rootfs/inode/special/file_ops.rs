use alloc::boxed::Box;

use vfs::file_ops::{FileIoctlCmd, FileIoctlReply, FileOps, FsmapRecord,
    FsmapRequest, FsmapSummary};
use vfs::{DirContext, FileType, Inode, KResult, VfsError};
use crate::rootfs::inode::data::Ext4StatData;

const HTREE_EOF: u64 = 0x7fff_ffff_ffff_ffff;
const RESET_POS: u64 = u64::MAX;

struct DirIterState {
    entries: alloc::vec::Vec<crate::htree::HtreeDirEntry>,
    next: usize,
    last_pos: u64,
}

struct DirInfo {
    state: sched::live::Mutex<DirIterState>,
}

fn new_dir_info() -> *mut DirInfo {
    Box::into_raw(Box::new(DirInfo { state: sched::live::Mutex::new(DirIterState {
        entries: alloc::vec::Vec::new(), next: 0, last_pos: RESET_POS,
    }) }))
}

fn dir_info(file: &vfs::File) -> &DirInfo {
    let mut raw = file.private_data();
    if raw == 0 {
        let candidate = new_dir_info();
        match file.compare_exchange_private_data(0, candidate as u64) {
            Ok(_) => raw = candidate as u64,
            Err(observed) => {
                // SAFETY: the failed compare-exchange never published this box.
                drop(unsafe { Box::from_raw(candidate) });
                raw = observed;
            }
        }
    }
    // SAFETY: this file's open/lazy path publishes only `DirInfo`; the file
    // reference pins it until final release clears and drops the box.
    unsafe { &*(raw as *const DirInfo) }
}

fn htree_cookie(major: u32, minor: u32) -> u64 {
    (u64::from(major >> 1) << 32) | u64::from(minor)
}

/// `file_operations` for a non-regular ext4 inode: `iterate`/readdir for a
/// directory, the `S_IFMT` default (`EISDIR`/`EINVAL`) otherwise. Shared
/// (ZST). # C: O(1)
pub(crate) struct Ext4StatFileOps;

pub(super) fn ext4_dirent_name(name: &[u8]) -> alloc::string::String {
    vfs::path_from_bytes(name)
}

impl FileOps for Ext4StatFileOps {
    fn on_open_file(&self, file: &vfs::File) -> KResult<()> {
        if file.inode().file_type() == FileType::Directory {
            let raw = new_dir_info();
            if file.compare_exchange_private_data(0, raw as u64).is_err() {
                // SAFETY: another owner was already installed; this box was not.
                drop(unsafe { Box::from_raw(raw) });
            }
        }
        Ok(())
    }

    fn on_release_file(&self, file: &vfs::File) {
        if file.inode().file_type() != FileType::Directory { return; }
        let raw = file.private_data() as *mut DirInfo;
        if !raw.is_null() {
            file.set_private_data(0);
            // SAFETY: final file release excludes operations and owns this box.
            drop(unsafe { Box::from_raw(raw) });
        }
    }

    fn getfsmap(&self, file: &vfs::File, request: &FsmapRequest,
        emit: &mut dyn FnMut(FsmapRecord) -> KResult<bool>) -> KResult<FsmapSummary>
    {
        crate::rootfs::fsmap::getfsmap(file, request, emit)
    }

    /// `ext4_sync_file` — Linux installs the same `fsync` slot on
    /// `ext4_dir_operations`, so `fsync(dirfd)` commits the directory's
    /// metadata rather than silently succeeding. # C: O(journal tx)
    fn fsync(&self, file: &vfs::File, datasync: bool) -> KResult<()> {
        crate::rootfs::inode::regular::ext4_sync_file(file.inode(), datasync)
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

    fn iterate(&self, inode: &Inode, ctx: &mut DirContext) -> KResult<()> {
        let d = inode.private::<Ext4StatData>().ok_or(VfsError::Eio)?;
        if !matches!(d.ft, FileType::Directory) { return Err(VfsError::Enotdir); }
        let mount = &d.st.mount;
        let names = crate::rootfs::inode::crypt::presenter(inode)?;
        // Directory size can grow during namespace mutation; until the
        // mutation owner publishes that size into the cached image, re-read
        // it so readdir cannot omit a newly allocated directory block.
        let dir_inode = mount.read_inode(d.ino).map_err(|_| VfsError::Eio)?;
        if dir_inode.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0 {
            let entries = crate::mount::inline::read_inline_dir_entries(mount, &dir_inode)
                .map_err(|_| VfsError::Eio)?;
            for (ino, file_type, name, cookie) in entries {
                if cookie <= ctx.pos { continue; }
                let hash = mount.dir_name_hash(&dir_inode, &name)
                    .map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?;
                let name = names.present(hash, &name)?;
                let dt = crate::dir::dirent_dtype(
                    (mount.sb.feature_incompat & crate::superblock::INCOMPAT_FILETYPE) != 0,
                    file_type,
                );
                if !ctx.emit_dt(&ext4_dirent_name(&name), crate::rootfs::inode::ids::ext4_wrap_ino(ino), dt, cookie) {
                    return Ok(());
                }
                ctx.pos = cookie;
            }
            return Ok(());
        }
        let bs = mount.sb.block_size as u64;
        // `EXT4_FEATURE_INCOMPAT_FILETYPE` is what makes byte 7 of a directory
        // record a `d_type`. On an ext2-style image without it that byte is the
        // high half of `name_len` (always 0 for a name <= 255), so reading it
        // unconditionally reports DT_UNKNOWN-as-DT_REG for EVERY entry,
        // subdirectories included.
        let has_filetype = (mount.sb.feature_incompat & crate::superblock::INCOMPAT_FILETYPE) != 0;
        // Linux `ext4_readdir`: `ctx->pos` is a BYTE OFFSET into the directory
        // file, advanced by each record's `rec_len`. An ordinal counter instead
        // would (a) shift every following cookie when an entry is inserted or
        // removed, breaking `telldir`/`seekdir` and any paginated `getdents`
        // that races a create/unlink, and (b) force a rescan from block 0 on
        // every call — O(N^2) for one full listing of a large directory.
        let mut pos = ctx.pos;
        while pos < dir_inode.size {
            let blk_idx = (pos / bs) as u32;
            #[cfg(feature = "debug-getdents")]
            ctx.debug_set_backend_block(vfs::DirDebugBackend::Ext4, blk_idx);
            // An unreadable block must NOT look like end-of-directory: Linux
            // propagates the error and the caller keeps whatever was packed.
            let blk = mount.read_file_block(&dir_inode, blk_idx).map_err(|_| VfsError::Eio)?;
            let base = blk_idx as u64 * bs;
            let mut off = (pos - base) as usize;
            while off < blk.len() {
                // A corrupt `rec_len` must surface, not silently truncate the
                // listing into something userspace reads as end-of-directory.
                let (e, next) = crate::dir::next_entry(&blk, off).map_err(|_| VfsError::Eio)?;
                let cookie = base + next as u64;
                if e.inode != 0 {
                    let hash = mount.dir_name_hash(&dir_inode, e.name)
                        .map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?;
                    let shown = names.present(hash, e.name)?;
                    let name = ext4_dirent_name(&shown);
                    if !name.is_empty() {
                        let dt = crate::dir::dirent_dtype(has_filetype, e.file_type);
                        // `d_ino` must be the SAME number `stat` reports. Every
                        // ext4 VFS inode is built with `ext4_wrap_ino`, so the
                        // raw on-disk number here disagreed with `st_ino` on
                        // every entry — which breaks `find -inum`, `getcwd(3)`'s
                        // `..`-walk fallback, and tar/rsync hardlink detection,
                        // all of which compare the two.
                        let d_ino = crate::rootfs::inode::ids::ext4_wrap_ino(e.inode);
                        if !ctx.emit_dt(&name, d_ino, dt, cookie) { return Ok(()); }
                    }
                }
                off = next;
            }
            pos = base + bs;
        }
        ctx.pos = dir_inode.size;
        Ok(())
    }

    fn iterate_file(&self, file: &vfs::File, ctx: &mut DirContext) -> KResult<()> {
        let inode = file.inode();
        let d = inode.private::<Ext4StatData>().ok_or(VfsError::Eio)?;
        if d.ft != FileType::Directory { return Err(VfsError::Enotdir); }
        let dir_inode = d.st.mount.read_inode(d.ino).map_err(|_| VfsError::Eio)?;
        if dir_inode.i_flags & crate::htree::EXT4_INDEX_FL == 0 {
            return self.iterate(inode, ctx);
        }

        let info = dir_info(file);
        // SAFETY: readdir runs in process context under the description's
        // position serialization; this lock owns sleepable cache refill I/O.
        let mut state = unsafe { info.state.lock() };
        if state.entries.is_empty() || file.dir_version_changed() {
            state.entries = d.st.mount.htree_readdir_entries(&dir_inode)
                .map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?;
            state.entries.sort_by(|left, right| {
                (left.major, left.minor, &left.name).cmp(&(right.major, right.minor, &right.name))
            });
            state.next = 0;
            state.last_pos = RESET_POS;
            file.set_f_version(vfs::inode::inode_query_iversion(inode));
        }
        if state.last_pos != ctx.pos {
            state.next = state.entries.partition_point(|entry| {
                htree_cookie(entry.major, entry.minor) < ctx.pos
            });
        }

        let names = crate::rootfs::inode::crypt::presenter(inode)?;
        let has_filetype = (d.st.mount.sb.feature_incompat
            & crate::superblock::INCOMPAT_FILETYPE) != 0;
        while state.next < state.entries.len() {
            let index = state.next;
            let entry = &state.entries[index];
            let cookie = htree_cookie(entry.major, entry.minor);
            let shown = names.present(entry.major, &entry.name)?;
            let name = ext4_dirent_name(&shown);
            let dtype = crate::dir::dirent_dtype(has_filetype, entry.file_type);
            if !ctx.emit_dt(&name, crate::rootfs::inode::ids::ext4_wrap_ino(entry.ino),
                            dtype, cookie) {
                state.last_pos = ctx.pos;
                return Ok(());
            }
            state.next = index + 1;
            state.last_pos = cookie;
        }
        ctx.pos = HTREE_EOF;
        state.last_pos = HTREE_EOF;
        Ok(())
    }

    fn seek_file(&self, file: &vfs::File, whence: vfs::SeekFrom, off: i64)
        -> Option<KResult<u64>>
    {
        let d = file.inode().private::<Ext4StatData>()?;
        if d.ft != FileType::Directory { return None; }
        let dir_inode = match d.st.mount.read_inode(d.ino) {
            Ok(inode) => inode,
            Err(_) => return Some(Err(VfsError::Eio)),
        };
        if dir_inode.i_flags & crate::htree::EXT4_INDEX_FL == 0 { return None; }
        let base = match whence {
            vfs::SeekFrom::Start => 0i128,
            vfs::SeekFrom::Current => i128::from(file.pos()),
            vfs::SeekFrom::End => i128::from(HTREE_EOF),
            vfs::SeekFrom::Data | vfs::SeekFrom::Hole => return Some(Err(VfsError::Einval)),
        };
        let position = base + i128::from(off);
        if !(0..=i128::from(HTREE_EOF)).contains(&position) {
            return Some(Err(VfsError::Einval));
        }
        Some(Ok(position as u64))
    }

    fn on_seek_file(&self, file: &vfs::File, _new_pos: u64) {
        if file.inode().file_type() != FileType::Directory || file.private_data() == 0 { return; }
        // SAFETY: llseek runs in process context and takes no spinlock before
        // invalidating this description's directory continuation state.
        let mut state = unsafe { dir_info(file).state.lock() };
        state.next = 0;
        state.last_pos = RESET_POS;
    }

    fn iterate_emits_dots(&self) -> bool { true }
}
