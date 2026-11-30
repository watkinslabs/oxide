//! Owning lookup results retain both mount policy and the live dentry across detach.
use std::sync::{Arc, Mutex};
use vfs::{Cred, Dentry, File, FileCred, FileType, Inode, InodeBuilder, InodeHold, InodeOps,
    KResult, LookupFlags, OpenFlags, VfsError, VfsPath, default_file_ops, mk_mode};
use vfs::fs::{FileSystem, FsFlags};
use vfs::mount::{self, MountPin};

mod common;

static SERIAL: Mutex<()> = Mutex::new(());

struct Tree;
impl FileSystem for Tree {
    fn name(&self) -> &str { "path-lifetime" }
    fn fs_flags(&self) -> FsFlags { FsFlags::FS_ALLOW_IDMAP }
    fn root(&self) -> Option<InodeHold> { Some(node(1, FileType::Directory)) }
}

struct Directory;
impl InodeOps for Directory {
    fn lookup(&self, _: &Inode, name: &str) -> KResult<InodeHold> {
        match name {
            "tree" => Ok(node(2, FileType::Directory)),
            "leaf" => Ok(node(3, FileType::Regular)),
            _ => Err(VfsError::Enoent),
        }
    }
}

fn node(ino: u64, kind: FileType) -> InodeHold {
    InodeHold::adopt(InodeBuilder::new(ino, mk_mode(kind, 0o755), Arc::new(Directory), default_file_ops()).build())
}

fn tree(namespace: u64, flags: u64) -> (VfsPath, Arc<Dentry>, VfsPath) {
    mount::set_current_ns_provider(common::current_namespace);
    let ns = common::namespace_for_key(namespace);
    common::set_current_namespace(ns.clone());
    common::install();
    common::register("/", Arc::new(Tree)).unwrap();
    let root = mount::root_path_for_ns(ns.id()).unwrap();
    let at = vfs::mountpoint_lookup_owned_cred(&root, &root, "/tree", Cred::root()).unwrap();
    let active = common::realize_active_sb(Arc::new(Tree), None, vfs::superblock::next_anon_dev(), "tree".into());
    mount::attach_sb_detached_at(Some(at.mountpoint.clone()), active, flags, 0,
        Some(Arc::new(vfs::Idmap::uniform(0, 1000, 1024))), None, Some(at.parent.mnt_id())).unwrap();
    let dir = vfs::path_lookup_owned_cred(&root, &root, "/tree", LookupFlags::default(), Cred::root()).unwrap();
    assert_ne!(dir.mnt_id(), root.mnt_id(), "path walk crossed onto the child mount");
    (root, at.mountpoint, dir)
}

#[test]
fn detached_directory_fd_can_resolve_and_open_until_final_path_put() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (root, mp, dir) = tree(1, 0);
    let m = dir.mount_pin().unwrap().mount().clone();
    let counted = dir.dentry().clone();
    let before = counted.d_count();
    let copy = dir.clone();
    assert_eq!(counted.d_count(), before + 1);
    drop(copy);
    assert_eq!(counted.d_count(), before);

    let dirfd = File::new_path(&dir, OpenFlags::O_PATH, FileCred::root());
    drop(dir);
    assert_eq!(mount::unregister_top(&mp, true), 1);
    mount::drain_delayed_mounts();
    assert!(mount::mount_by_id(m.mnt_id).is_none());
    assert_eq!(m.sb().s_active(), 1);

    let start = VfsPath::from_file(&dirfd);
    let leaf = vfs::path_lookup_owned_cred(&start, &root, "leaf", LookupFlags::default(), Cred::root()).unwrap();
    assert_eq!(leaf.inode().ino(), 3);
    assert_eq!(leaf.idmap().map_out_uid(7), 1007);
    let file = vfs::file::open_file_path(&leaf, OpenFlags::O_RDONLY, FileCred::root(), None).unwrap();
    assert!(Arc::ptr_eq(&file.vfsmount().unwrap(), &m));
    drop((dirfd, file, start));
    vfs::file::drain_delayed_files();
    mount::drain_delayed_mounts();
    assert_eq!(m.mnt_count(), 1, "only the lookup result retains the detached mount");
    assert_eq!(m.sb().s_active(), 1);
    drop(leaf);
    assert_eq!(m.mnt_count(), 0);
    assert!(MountPin::try_get(&m).is_none());
    mount::drain_delayed_mounts();
    assert_eq!(m.sb().s_active(), 0);
}

#[test]
fn detached_readonly_path_retains_write_and_setattr_policy() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (root, mp, dir) = tree(2, mount::MNT_RDONLY);
    let leaf = vfs::path_lookup_owned_cred(&dir, &root, "leaf", LookupFlags::default(), Cred::root()).unwrap();
    assert_eq!(mount::unregister_top(&mp, true), 1);
    assert!(leaf.readonly());
    assert!(matches!(leaf.write_guard(), Err(VfsError::Erofs)));
    assert!(matches!(vfs::file::open_file_path(&leaf, OpenFlags::O_WRONLY, FileCred::root(), None), Err(VfsError::Erofs)));
    let mut ia = vfs::Iattr { valid: vfs::ATTR_MODE, mode: 0o600, ..Default::default() };
    assert_eq!(vfs::notify_change_path(&leaf, &mut ia, &Cred::root(), 1), Err(VfsError::Erofs));
    assert_eq!(vfs::notify_change_mnt(leaf.inode(), leaf.mnt_id(), &mut ia, &Cred::root(), 1), Err(VfsError::Estale));
    drop((leaf, dir));
    mount::drain_delayed_mounts();
}

#[test]
fn path_put_no_expire_preserves_the_second_pass_expiry_mark() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (_, _, dir) = tree(3, 0);
    let m = dir.mount_pin().unwrap().mount().clone();
    let list = mount::expire_list_create();
    mount::mnt_expire_add(list, &m);
    let normal = dir.clone();
    assert_eq!(mount::mark_mounts_for_expiry(list), 0);
    drop(normal);
    assert_eq!(m.internal_flags() & mount::MNT_EXPIRE_MARK, 0);
    assert_eq!(mount::mark_mounts_for_expiry(list), 0);
    dir.put_no_expire();
    assert_ne!(m.internal_flags() & mount::MNT_EXPIRE_MARK, 0);
    assert_eq!(mount::mark_mounts_for_expiry(list), 1);
    mount::drain_delayed_mounts();
    assert_eq!(m.sb().s_active(), 0);
}
