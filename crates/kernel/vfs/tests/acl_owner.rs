use std::sync::Arc;
use vfs::{Inode, InodeOps, InodeBuilder, FileType, CreateCtx, KResult, VfsError};
use vfs::posix_acl::{self, AclEntry, AclType, ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER};

fn entries(user: u32) -> Vec<AclEntry> {
    vec![AclEntry { tag: ACL_USER_OBJ, perm: 7, id: u32::MAX },
        AclEntry { tag: ACL_USER, perm: 4, id: user },
        AclEntry { tag: ACL_GROUP_OBJ, perm: 0, id: u32::MAX },
        AclEntry { tag: ACL_MASK, perm: 4, id: u32::MAX },
        AclEntry { tag: ACL_OTHER, perm: 0, id: u32::MAX }]
}
struct Partial;
impl InodeOps for Partial {
    fn set_acl(&self, inode: &Inode, ty: AclType, acl: Option<Vec<AclEntry>>, _ctx: &CreateCtx<'_>) -> KResult<()> {
        inode.setxattr(ty.xattr_name(), posix_acl::to_xattr(acl.as_deref().unwrap()), false, false)
            .map_err(|_| VfsError::Eio)?;
        Err(VfsError::Eio)
    }
}
#[test]
fn failed_backend_completion_invalidates_previously_decoded_acl() {
    let inode = InodeBuilder::new(1, vfs::mk_mode(FileType::Regular, 0o700),
        Arc::new(Partial), vfs::default_file_ops()).xattrs(vfs::SimpleXattrs::new()).build();
    assert!(inode.get_inode_acl(AclType::Access).unwrap().is_none());
    assert_eq!(inode.set_posix_acl(AclType::Access, Some(entries(42)), &CreateCtx::root()), Err(VfsError::Eio));
    assert_eq!(inode.get_inode_acl(AclType::Access).unwrap().unwrap()[1].id, 42);
}
#[test]
fn generic_xattr_storage_does_not_implicitly_advertise_acl_set_support() {
    let inode = InodeBuilder::new(1, vfs::mk_mode(FileType::Regular, 0o700),
        vfs::default_inode_ops(), vfs::default_file_ops()).xattrs(vfs::SimpleXattrs::new()).build();
    assert_eq!(inode.set_posix_acl(AclType::Access, Some(entries(42)), &CreateCtx::root()), Err(VfsError::Eopnotsupp));
}
#[test]
fn named_acl_ids_are_mapped_during_evaluation_without_rewriting_cache() {
    let acl = entries(42);
    let map = vfs::Idmap::uniform(0, 1000, 100);
    assert!(posix_acl::permission_idmapped(&map, &acl, 1042, 1, 2, 4, |_| false).is_ok());
    assert!(posix_acl::permission(&acl, 1042, 1, 2, 4, |_| false).is_err());
    assert_eq!(acl[1].id, 42);
}

#[test]
fn mounted_open_uses_mapped_owner_for_access_and_noatime() {
    let inode = InodeBuilder::new(1, vfs::mk_mode(FileType::Regular, 0o600),
        vfs::default_inode_ops(), vfs::default_file_ops()).owner(7, 8).build();
    let map = vfs::Idmap::uniform(0, 1000, 100);
    let mut caller = vfs::Cred::root();
    caller.uid = 1007; caller.gid = 1008;
    caller.cap_dac_override = false; caller.cap_dac_read_search = false; caller.cap_fowner = false;
    let intent = vfs::namei::OpenIntent { noatime: true, ..Default::default() };
    assert_eq!(vfs::namei::may_open_idmapped(&map, &inode, true, false, intent, &caller), Ok(()));
    assert_eq!(vfs::namei::may_open_at(&inode, true, false, intent, &caller), Err(VfsError::Eacces));
    caller.uid = 7;
    assert_eq!(vfs::namei::may_open_idmapped(&map, &inode, false, false, intent, &caller), Err(VfsError::Eperm));
}
