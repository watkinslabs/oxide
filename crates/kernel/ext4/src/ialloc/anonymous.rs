//! Anonymous inode creation and its crash-durable orphan-list enrollment.

use crate::inode::{Inode, S_IFREG};
use crate::mount::{Mount, MountError};

impl Mount {
    /// Create an anonymous regular file with the anonymous object's default
    /// owner ids. # C: O(1) inode allocation + metadata transaction
    pub fn create_anonymous(&self, parent_ino: u32, mode_perm: u16) -> Result<u32, MountError> {
        self.create_anonymous_as(parent_ino, mode_perm, 0, 0)
    }

    /// Create an anonymous regular file with explicit owner ids. # C: O(1)
    pub fn create_anonymous_as(&self, parent_ino: u32, mode_perm: u16, uid: u32, gid: u32)
        -> Result<u32, MountError>
    {
        self.create_anonymous_inode(parent_ino, mode_perm, uid, gid).map(|(ino, _)| ino)
    }

    /// Return a freshly allocated anonymous inode without an inherited ACL.
    /// # C: O(1) inode allocation + metadata transaction
    pub fn create_anonymous_inode(&self, parent_ino: u32, mode_perm: u16, uid: u32, gid: u32)
        -> Result<(u32, Inode), MountError>
    {
        let metadata = crate::ialloc::CreateMetadata::empty();
        self.create_anonymous_inode_inner(parent_ino, mode_perm, uid, gid, &metadata, || Ok(()), || Ok(()))
    }

    /// Return a freshly allocated anonymous inode with its access ACL stored
    /// before it is enrolled in the orphan list. # C: same as `create_anonymous_inode`
    pub(crate) fn create_anonymous_inode_with_metadata(
        &self,
        parent_ino: u32,
        mode_perm: u16,
        uid: u32,
        gid: u32,
        metadata: &crate::ialloc::CreateMetadata,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<(u32, Inode), MountError> {
        self.create_anonymous_inode_inner(parent_ino, mode_perm, uid, gid, metadata, charge, cleanup)
    }

    fn create_anonymous_inode_inner(
        &self,
        parent_ino: u32,
        mode_perm: u16,
        uid: u32,
        gid: u32,
        metadata: &crate::ialloc::CreateMetadata,
        charge: impl FnOnce() -> Result<(), MountError>,
        cleanup: impl FnOnce() -> Result<(), MountError>,
    ) -> Result<(u32, Inode), MountError> {
        self.create_op(|mount| mount.create_credits(None, 0, metadata), |m| {
            let parent_group = (parent_ino - 1) / m.sb.inodes_per_group;
            m.with_new_inode_cleanup(parent_group, false, |new| {
            let new_ino = new.ino;
            let mut node = m.init_inode(parent_ino, new_ino, S_IFREG | (mode_perm & 0x0FFF), 0, uid, gid)?;
            new.initialized();
            metadata.store(m, new_ino, &mut node)?;
            m.orphan_add(new_ino)?;
            new.published();
            Ok((new_ino, node))
            }, charge, cleanup)
        })
    }
}
