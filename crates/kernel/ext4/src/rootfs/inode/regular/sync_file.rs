use vfs::{FileType, Inode, KResult};
use crate::rootfs::inode::data::Ext4FileData;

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
    let Some((st, _ino)) = crate::rootfs::inode::data::ext4_state_of(inode) else {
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
