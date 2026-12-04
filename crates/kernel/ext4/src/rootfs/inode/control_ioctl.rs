//! Inode and filesystem control ioctls over canonical ext4 owners.

use core::sync::atomic::Ordering;

use vfs::{Inode, KResult, VfsError};

use super::data::{Ext4FileData, Ext4StatData, ext4_state_of};

fn precached(inode: &Inode) -> Option<&core::sync::atomic::AtomicBool> {
    inode.private::<Ext4FileData>().map(|d| &d.extent_precached)
        .or_else(|| inode.private::<Ext4StatData>().map(|d| &d.extent_precached))
}

/// Warm the complete extent tree into the mount's canonical metadata cache. # C: O(extents)
pub(crate) fn precache(inode: &Inode) -> KResult<()> {
    let (st, ino) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    let _inode = inode.inode_lock_shared();
    st.mount.extent_map(ino).map_err(crate::mount::errors::vfs_errno)?;
    precached(inode).ok_or(VfsError::Eio)?.store(true, Ordering::Release);
    Ok(())
}

/// Drop discretionary extent metadata after owner-or-capable admission. # C: O(cache)
pub(crate) fn clear(inode: &Inode, idmap: &vfs::idmap::Idmap,
    cred: &vfs::Cred) -> KResult<()>
{
    if !vfs::inode::inode_owner_or_capable(idmap, inode, cred) {
        return Err(VfsError::Eacces);
    }
    let (st, _) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.invalidate_all_metadata_cache();
    precached(inode).ok_or(VfsError::Eio)?.store(false, Ordering::Release);
    Ok(())
}

/// Return the userspace-visible subset of ext4 inode state. # C: O(1)
pub(crate) fn state(inode: &Inode) -> KResult<u32> {
    Ok(u32::from(precached(inode).ok_or(VfsError::Eio)?.load(Ordering::Acquire)))
}

/// Apply the filesystem-wide forced-shutdown transition. # C: O(dirty filesystem)
pub(crate) fn shutdown(inode: &Inode, mode: u32, cap_sys_admin: bool) -> KResult<()> {
    if !cap_sys_admin { return Err(VfsError::Eperm); }
    let (st, _) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    let sb = st.i_sb().ok_or(VfsError::Eio)?;
    st.mount.force_shutdown(&sb, mode)
}

/// Flush and optionally erase the mounted journal. # C: O(dirty filesystem + journal)
pub(crate) fn checkpoint(inode: &Inode, flags: u32, cap_sys_admin: bool) -> KResult<()> {
    if !cap_sys_admin { return Err(VfsError::Eperm); }
    let (st, _) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.checkpoint_ioctl(flags)
}

/// Validate the shared online-resize gate against the canonical live superblock. # C: O(1)
pub(crate) fn resize_prepare(inode: &Inode, cap_sys_resource: bool,
    reject_bigalloc: bool) -> KResult<()>
{
    if !cap_sys_resource { return Err(VfsError::Eperm); }
    let (st, _) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.resize_begin(reject_bigalloc)
}

/// Release the shared online-resize gate after every admitted ioctl path. # C: O(1)
pub(crate) fn resize_end(inode: &Inode) -> KResult<()> {
    let (st, _) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.resize_end();
    Ok(())
}

/// Extend the existing final allocation group after capability and mount-write admission.
/// # C: O(block size + GDT blocks)
pub(crate) fn group_extend(inode: &Inode, blocks: u64, cap_sys_resource: bool) -> KResult<()> {
    if !cap_sys_resource { return Err(VfsError::Eperm); }
    let (st, _) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.group_extend(blocks).map_err(crate::mount::errors::vfs_errno)
}

pub(crate) fn group_add(inode: &Inode, input: vfs::Ext4NewGroupInput,
    cap_sys_resource: bool) -> KResult<()>
{
    if !cap_sys_resource { return Err(VfsError::Eperm); }
    let (st, _) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.group_add(input).map_err(crate::mount::errors::vfs_errno)
}

pub(crate) fn resize_fs(inode: &Inode, blocks: u64, cap_sys_resource: bool) -> KResult<()> {
    if !cap_sys_resource { return Err(VfsError::Eperm); }
    let (st, _) = ext4_state_of(inode).ok_or(VfsError::Eio)?;
    st.mount.resize_fs(blocks).map_err(crate::mount::errors::vfs_errno)
}
