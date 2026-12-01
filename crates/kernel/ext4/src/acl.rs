//! Ext4 default-ACL inheritance at the new-inode boundary.

use alloc::string::String;
use alloc::vec::Vec;

use vfs::posix_acl::{self, AclType, NewKind};
use vfs::{Inode, KResult, VfsError};

/// The mode and stored ACL records a new inode receives from its parent.
pub(crate) struct Inherited {
    pub(crate) mode: u16,
    access: Option<Vec<u8>>,
    default: Option<Vec<u8>>,
}

/// Fold `parent`'s default ACL and `umask` into a new object's mode and ACLs.
/// A malformed parent ACL aborts the create rather than changing the requested
/// permissions by silently falling back to the umask. # C: O(N_entries)
pub(crate) fn inherit(parent: &Inode, mode: u16, umask: u16, kind: NewKind) -> KResult<Inherited> {
    // Linux posix_acl_create() returns no ACL when the superblock does not
    // advertise POSIX ACL support, and applies only the caller's umask. The
    // VFS ACL accessor reports EOPNOTSUPP for that same state; it is not a
    // create failure.
    if parent.i_sb().is_some_and(|sb| !sb.is_posixacl()) {
        return Ok(Inherited { mode: mode & !umask, access: None, default: None });
    }
    let parent_default = match kind {
        NewKind::Symlink => None,
        _ => parent.get_inode_acl(AclType::Default)?,
    };
    let made = posix_acl::acl_create(parent_default.as_deref(), mode, umask, kind)
        .map_err(|e| VfsError::from_posix_errno(e as i32))?;
    let access = made.access.as_deref().map(posix_acl::disk::to_disk).transpose()
        .map_err(|e| VfsError::from_posix_errno(e as i32))?;
    let default = made.default.as_deref().map(posix_acl::disk::to_disk).transpose()
        .map_err(|e| VfsError::from_posix_errno(e as i32))?;
    Ok(Inherited { mode: made.mode, access, default })
}

impl Inherited {
    /// Append the inherited records to the one create-metadata set. # C: O(N_entries)
    pub(crate) fn append_entries(&self, entries: &mut Vec<(String, Vec<u8>)>) {
        if let Some(value) = &self.default {
            entries.push((String::from(posix_acl::XATTR_NAME_ACL_DEFAULT), value.clone()));
        }
        if let Some(value) = &self.access {
            entries.push((String::from(posix_acl::XATTR_NAME_ACL_ACCESS), value.clone()));
        }
    }

    /// # C: O(1)
    #[cfg(test)]
    pub(crate) fn test_access(value: Vec<u8>) -> Self {
        Self { mode: 0o600, access: Some(value), default: None }
    }
}
