//! ACL interchange and permission boundary; filesystem hooks own persistence.
extern crate alloc;
use alloc::vec::Vec;
use syscall::errno::Errno;
use vfs::{FileType, Idmap, InodeRef};
use vfs::posix_acl::{self, AclEntry, AclType, ACL_USER, ACL_GROUP};
use super::policy::{err, may_write_xattr, XattrCred, NAME_ACL_ACCESS, NAME_ACL_DEFAULT};

pub fn is_acl_name(name: &str) -> bool { name == NAME_ACL_ACCESS || name == NAME_ACL_DEFAULT }

/// Decode caller namespace IDs before taking inode ownership; mount mapping
/// validity is checked later, after the ACL permission gates.
fn decode(value: &[u8]) -> Result<Vec<AclEntry>, i64> {
    if value.is_empty() { return Ok(Vec::new()); }
    let mut entries = posix_acl::from_xattr(value).map_err(err)?;
    for entry in &mut entries {
        let mapped = match entry.tag {
            ACL_USER => sched::cred::make_kuid(entry.id),
            ACL_GROUP => sched::cred::make_kgid(entry.id),
            _ => continue,
        };
        entry.id = mapped.ok_or(err(Errno::Einval))?;
    }
    Ok(entries)
}

fn store(idmap: &Idmap, inode: &InodeRef, ty: AclType, acl: Option<Vec<AclEntry>>, c: &XattrCred) -> Result<(), i64> {
    let ctx = vfs::CreateCtx { idmap, cred: &c.cred, umask: 0 };
    inode.set_posix_acl(ty, acl, &ctx).map_err(|error| -(error as i64))?;
    super::ops::notify_xattr(inode);
    Ok(())
}

/// Import and authorize an ACL for the backend publication owner. # C: O(ACL entries + backend I/O)
pub fn set_acl(idmap: &Idmap, inode: &InodeRef, name: &str, value: Vec<u8>, c: &XattrCred) -> Result<(), i64> {
    if inode.i_sb().is_some_and(|sb| !sb.is_posixacl()) { return Err(err(Errno::Eopnotsupp)); }
    let mut entries = decode(&value)?;
    let _writer = inode.inode_lock();
    may_write_xattr(inode)?;
    super::policy::lsm_set_gate(inode, name, &value)?;
    let ty = AclType::from_xattr_name(name).ok_or(err(Errno::Einval))?;
    if ty == AclType::Default && inode.file_type() != FileType::Directory {
        return if entries.is_empty() { Ok(()) } else { Err(err(Errno::Eacces)) };
    }
    if !c.owns(inode, idmap) { return Err(err(Errno::Eperm)); }
    for entry in &mut entries {
        entry.id = match entry.tag {
            ACL_USER => idmap.map_in_uid(entry.id),
            ACL_GROUP => idmap.map_in_gid(entry.id),
            _ => continue,
        };
        if entry.id == u32::MAX { return Err(err(Errno::Einval)); }
    }
    if !entries.is_empty() { posix_acl::validate(&entries).map_err(err)?; }
    let acl = if entries.is_empty() { None } else { Some(entries) };
    store(idmap, inode, ty, acl, c)
}

/// Authorize ACL removal through the owning backend. # C: O(backend I/O)
pub fn remove_acl(idmap: &Idmap, inode: &InodeRef, name: &str, c: &XattrCred) -> Result<(), i64> {
    if inode.i_sb().is_some_and(|sb| !sb.is_posixacl()) { return Err(err(Errno::Eopnotsupp)); }
    let _writer = inode.inode_lock();
    may_write_xattr(inode)?;
    super::policy::lsm_remove_gate(inode, name)?;
    if name == NAME_ACL_DEFAULT && inode.file_type() != FileType::Directory { return Ok(()); }
    if !c.owns(inode, idmap) { return Err(err(Errno::Eperm)); }
    let ty = AclType::from_xattr_name(name).ok_or(err(Errno::Einval))?;
    store(idmap, inode, ty, None, c)
}

/// Export cached filesystem IDs through the caller mount and namespace. # C: O(ACL entries + backend I/O)
pub fn get_acl(idmap: &Idmap, inode: &InodeRef, name: &str) -> Result<Vec<u8>, i64> {
    let ty = AclType::from_xattr_name(name).ok_or(err(Errno::Einval))?;
    let entries = inode.get_inode_acl(ty).map_err(|error| -(error as i64))?.ok_or(err(Errno::Enodata))?;
    let mut entries = entries.to_vec();
    for entry in &mut entries {
        entry.id = match entry.tag {
            ACL_USER => sched::cred::from_kuid_munged(idmap.map_out_uid(entry.id)),
            ACL_GROUP => sched::cred::from_kgid_munged(idmap.map_out_gid(entry.id)),
            _ => continue,
        };
    }
    Ok(posix_acl::to_xattr(&entries))
}
