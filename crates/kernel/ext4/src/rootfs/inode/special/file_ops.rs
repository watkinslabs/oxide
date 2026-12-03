use vfs::file_ops::{FileIoctlCmd, FileIoctlReply, FileOps, FsmapRecord,
    FsmapRequest, FsmapSummary};
use vfs::{DirContext, FileType, Inode, KResult, VfsError};
use crate::rootfs::inode::data::Ext4StatData;

/// `file_operations` for a non-regular ext4 inode: `iterate`/readdir for a
/// directory, the `S_IFMT` default (`EISDIR`/`EINVAL`) otherwise. Shared
/// (ZST). # C: O(1)
pub(crate) struct Ext4StatFileOps;

pub(super) fn ext4_dirent_name(name: &[u8]) -> alloc::string::String {
    vfs::path_from_bytes(name)
}

impl FileOps for Ext4StatFileOps {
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

    fn iterate_emits_dots(&self) -> bool { true }
}
