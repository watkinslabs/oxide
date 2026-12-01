use super::*;

fn mounted(root: &InodeHold, map: vfs::Idmap) -> (Arc<vfs::mount::Mount>, vfs::VfsPath) {
    let sb = root.i_sb().unwrap();
    let dentry = vfs::Dentry::new_root(root.as_ref().clone());
    sb.set_s_root(dentry.clone());
    let active = vfs::ActiveSuper::from_legacy_mount(|| Ok(sb)).unwrap();
    let mount = vfs::mount::create_anon_mount(active, 0, 0, Some(Arc::new(map))).unwrap();
    let path = vfs::VfsPath::new(mount.mnt_id, dentry, root.as_ref().clone(), None).unwrap();
    (mount, path)
}

#[test]
fn mounted_layer_paths_retain_maps_through_acl_copyup_and_detached_lookup() {
    let up = layer(730);
    let lo = layer(731);
    let work = mkpath(&up, "workbase");
    let lower = mkfile(&lo, "acl", b"image");
    lower.set_owner(2007, 2008).unwrap();
    let acl = vec![
        AclEntry { tag: ACL_USER_OBJ, perm: 6, id: ACL_UNDEFINED_ID },
        AclEntry { tag: ACL_USER, perm: 4, id: 2042 },
        AclEntry { tag: ACL_GROUP_OBJ, perm: 0, id: ACL_UNDEFINED_ID },
        AclEntry { tag: ACL_MASK, perm: 4, id: ACL_UNDEFINED_ID },
        AclEntry { tag: ACL_OTHER, perm: 0, id: ACL_UNDEFINED_ID },
    ];
    lower.setxattr("system.posix_acl_access", to_xattr(&acl), false, false).unwrap();
    lower.set_perm(0o640).unwrap();
    let (upper_mount, upper_path) = mounted(&up, vfs::Idmap::uniform(1000, 0, 100));
    let (lower_mount, lower_path) = mounted(&lo, vfs::Idmap::uniform(2000, 0, 100));
    let work_dentry = vfs::Dentry::new(Some(upper_path.dentry().clone()), "workbase".into(), work.as_ref().clone());
    let work_path = upper_path.with_dentry(work_dentry, work.as_ref().clone(), None);
    let resolved_lower = lower_path.clone();
    let resolved_upper = upper_path.clone();
    let resolved_work = work_path.clone();
    let resolve = move |name: &str| match name {
        "/lower" => Ok(resolved_lower.clone()), "/upper" => Ok(resolved_upper.clone()),
        "/work" => Ok(resolved_work.clone()), _ => Err(Errno::Enoent),
    };
    let fs = OverlayFs::open_with_paths(OPTS, &resolve, true, &Cred::root()).unwrap();
    // Retained production paths continue owning the original attachments;
    // dropping the producer paths cannot turn the mapping into identity.
    drop(resolve);
    drop(work_path); drop(upper_path); drop(lower_path);
    vfs::mount::dissolve_anon(&upper_mount);
    vfs::mount::dissolve_anon(&lower_mount);
    let over = fs.root_inode().lookup("acl").unwrap();
    assert_eq!(over.uid(), Some(7));
    assert_eq!(over.getattr(&vfs::IDENTITY).uid, 7);
    let user = Cred { uid: 42, gid: 99, cap_dac_override: false, cap_dac_read_search: false,
        cap_fowner: false, cap_chown: false, cap_fsetid: false, groups: GroupList::empty() };
    assert_eq!(over.permission(MAY_READ, &user), Ok(()));
    assert_eq!(over.get_inode_acl(vfs::posix_acl::AclType::Access).unwrap().unwrap()[1].id, 42);
    crate::inode::ops::copy_up_chain(&over).unwrap();
    let upper = find_path(&up, "acl").unwrap();
    assert_eq!(upper.uid(), Some(1007));
    let upper_acl = upper.get_inode_acl(vfs::posix_acl::AclType::Access).unwrap().unwrap();
    assert_eq!(upper_acl[1].id, 1042);
    assert_eq!(over.getattr(&vfs::IDENTITY).uid, 7);
    assert_eq!(over.permission(MAY_READ, &user), Ok(()));
    drop(over); drop(fs);
}
