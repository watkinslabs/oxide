//! Backend ACL publication shares the existing xattr storage owner.
use alloc::vec::Vec;
use vfs::{Inode, CreateCtx, KResult, VfsError};
use vfs::posix_acl::{AclEntry, AclType};

/// Prepare access mode once, then publish ACL storage and its inode fields.
/// # C: O(xattr entries + affected metadata)
pub(crate) fn set_inode_acl(inode: &Inode, ty: AclType, acl: Option<Vec<AclEntry>>,
    ctx: &CreateCtx<'_>) -> KResult<()>
{
    let update = vfs::posix_acl::prepare_set(inode, ty, acl, ctx)?;
    let mut loaded = super::xattr_guard(inode).map_err(|error| match error {
        vfs::XattrError::Fs(error) => error,
        vfs::XattrError::NotSup => VfsError::Eopnotsupp,
        vfs::XattrError::NotFound => VfsError::Enoent,
        vfs::XattrError::Exists => VfsError::Eexist,
    })?;
    let store = inode.simple_xattrs().ok_or(VfsError::Eopnotsupp)?;
    let (state, ino) = super::ext4_state_of(inode).ok_or(VfsError::Eio)?;
    let mut entries = store.entries();
    entries.retain(|(name, _)| name != ty.xattr_name());
    if let Some(acl) = update.acl.as_ref() {
        let value = vfs::posix_acl::disk::to_disk(acl).map_err(|e| VfsError::from_posix_errno(e as i32))?;
        entries.push((ty.xattr_name().into(), value));
    }
    let ctime = vfs::inode_times::current_time(inode, vfs::inode_times::realtime_now_ns());
    let projection = crate::xattr::XattrUpdate { mode: update.mode, flags: None, ctime };
    let result = state.mount.store_xattrs_with_update(ino, &entries, Some(projection), || {
        if let Some(mode) = update.mode { inode.set_perm(mode).map_err(|_| crate::MountError::BadBlock)?; }
        inode.set_times(None, None, ctime).map_err(|_| crate::MountError::BadBlock)?;
        store.replace_all(&entries);
        Ok(())
    });
    if result.is_err() { *loaded = false; }
    result.map_err(super::super::regular::vfs_error_from_mount)
}
