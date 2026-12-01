use alloc::sync::Arc;
use alloc::vec::Vec;

use vfs::{FileType, Inode, KResult, VfsError};

use super::inode_ops::Ext4StatInodeOps;

/// Read and present a symlink target through the inode's canonical crypto slot. # C: inode/data I/O
pub(super) fn read(inode: &Inode) -> KResult<Vec<u8>> {
    let d = Ext4StatInodeOps::data(inode)?;
    if d.ft != FileType::Symlink { return Err(VfsError::Einval); }
    let mount = &d.st.mount;
    let cached = d.raw_valid.load(core::sync::atomic::Ordering::Acquire);
    let raw = if cached { d.raw.lock().clone() }
        else { Arc::new(mount.read_inode(d.ino).map_err(|_| VfsError::Eio)?) };
    let encrypted = inode.i_flags() & vfs::inode::S_ENCRYPTED != 0;
    if !encrypted {
        if let Some(target) = raw.fast_symlink_target() { return Ok(target.to_vec()); }
        if let Some(target) = d.link_target.lock().as_ref().cloned() { return Ok(target); }
    }
    let stored = if let Some(target) = raw.fast_symlink_target() {
        target.to_vec()
    } else if raw.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0 {
        crate::mount::inline::read_inline_data(mount, &raw, 0, d.size as usize)
            .map_err(|_| VfsError::Eio)?
    } else {
        let blk = mount.read_file_block(&raw, 0).map_err(|_| VfsError::Eio)?;
        let n = (d.size as usize).min(blk.len());
        blk[..n].to_vec()
    };
    if encrypted { return crate::rootfs::inode::crypt::present_symlink(inode, &stored); }
    *d.link_target.lock() = Some(stored.clone());
    Ok(stored)
}

/// Create one symlink with pre-transaction fscrypt preparation. # C: namespace + inode/data I/O
pub(super) fn create(inode: &Inode, name: &str, target: &[u8], ctx: &vfs::CreateCtx,
    check_existing: bool) -> KResult<()> {
    let d = Ext4StatInodeOps::data(inode)?;
    if d.ft != FileType::Directory { return Err(VfsError::Enotdir); }
    let disk_name = crate::rootfs::inode::crypt::create_name(inode, name.as_bytes())?;
    if check_existing && Ext4StatInodeOps::name_exists(d, &disk_name)? { return Err(VfsError::Eexist); }
    let (uid, gid, _) = d.st.mount.new_inode_owner(ctx, inode, 0o777, 0o777, vfs::types::S_IFLNK);
    let crypt = crate::rootfs::inode::crypt::prepare_new(inode, FileType::Symlink)?;
    let bs = d.st.mount.sb.block_size as usize;
    let disk_len = match crypt.as_ref() {
        Some(crypt) => crypt.symlink_len(target.len(), bs)?,
        None => target.len().checked_add(1).filter(|len| *len <= bs).ok_or(VfsError::Enametoolong)?,
    };
    let (context, pending) = match crypt {
        Some(crypt) => { let (context, pending) = crypt.into_parts(); (Some(context), Some(pending)) }
        None => (None, None),
    };
    let metadata = crate::ialloc::CreateMetadata::new(None, context.as_ref());
    let parent_projid = inode.projid();
    let charge = || crate::rootfs::quota::charge_new_inode_with_projid(&d.st, parent_projid, uid, gid)
        .map_err(crate::MountError::Quota);
    let cleanup = || crate::rootfs::quota::rollback_new_inode_charge_with_projid(&d.st, parent_projid, uid, gid)
        .map_err(crate::MountError::Quota);
    let parent_raw = d.mutation_parent(inode);
    let created = match parent_raw.as_ref() {
        Some(parent) => d.st.mount.create_symlink_with_metadata_parent(
            parent, &disk_name, target, disk_len, uid, gid, &metadata, pending, charge, cleanup),
        None => d.st.mount.create_symlink_with_metadata(
            d.ino, &disk_name, target, disk_len, uid, gid, &metadata, pending, charge, cleanup),
    }.map_err(crate::rootfs::inode::regular::vfs_error_from_mount)?;
    d.st.forget_created_ino(created.ino);
    d.refresh_namespace_size(inode);
    let child = d.st.wrap_created_any(created.ino, &created.node);
    if let Some(crypt) = created.crypt {
        crate::rootfs::inode::crypt::publish_new(child.inode(), crypt)?;
    }
    Ok(())
}
