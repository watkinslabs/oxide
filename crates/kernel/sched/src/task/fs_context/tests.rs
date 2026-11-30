use super::*;
use alloc::boxed::Box;
use vfs::{ActiveSuper, FileType, InodeBuilder, InodeHold, SimpleSuperOps, SuperBlock};
use vfs::fs::{FsFlags, FsType};
use vfs::mount::{create_anon_mount, dissolve_anon, drain_delayed_mounts, Mount};

fn mounted_root(mount: &Mount) -> VfsPath {
    let dentry = mount.mnt_root().unwrap();
    let inode = dentry.inode().unwrap();
    VfsPath::new(mount.mnt_id, dentry, inode, None).unwrap()
}

#[test]
fn fs_context_namespace_remap_transfers_pins_or_keeps_both_old_paths() {
    let inode = InodeBuilder::new(1, vfs::mk_mode(FileType::Directory, 0o755),
        vfs::default_inode_ops(), vfs::default_file_ops()).build();
    let fs_type = FsType::new("path-remap", 1, FsFlags::empty(),
        Box::new(|_, _, _, _, _, _| Err(vfs::VfsError::Einval)));
    let active = ActiveSuper::from_legacy_mount(|| Ok(SuperBlock::from_ops(
        fs_type, Arc::new(SimpleSuperOps { magic: 1, block_size: 4096, options: String::new() }),
        Some(InodeHold::adopt(inode)), 1, vfs::superblock::next_anon_dev(), 4096,
        "path-remap".into(), Arc::new(())))).unwrap();
    let second = create_anon_mount(ActiveSuper::acquire(active.sb()).unwrap(), 0, 0, None).unwrap();
    let stale = create_anon_mount(ActiveSuper::acquire(active.sb()).unwrap(), 0, 0, None).unwrap();
    let first = create_anon_mount(active, 0, 0, None).unwrap();

    let owner = FsContext::new();
    owner.set_root("/".into(), mounted_root(&first));
    owner.set_cwd("/".into(), mounted_root(&second));
    dissolve_anon(&stale);
    drain_delayed_mounts();
    let result = owner.remap_mount_ids(&[(first.mnt_id, second.mnt_id), (second.mnt_id, stale.mnt_id)]);
    assert_eq!(result, Err(vfs::VfsError::Estale));
    assert_eq!(owner.root_vfs().unwrap().mnt_id(), first.mnt_id);
    assert_eq!(owner.cwd_vfs().unwrap().mnt_id(), second.mnt_id);
    assert_eq!((first.mnt_count(), second.mnt_count()), (1, 1));

    dissolve_anon(&first);
    assert!(first.mnt_root().is_some());
    owner.remap_mount_ids(&[(first.mnt_id, second.mnt_id)]).unwrap();
    assert_eq!(owner.root_vfs().unwrap().mnt_id(), second.mnt_id);
    assert_eq!((first.mnt_count(), second.mnt_count()), (0, 2));
    drain_delayed_mounts();
    assert!(first.mnt_root().is_none());
    drop(owner);
    dissolve_anon(&second);
    drain_delayed_mounts();
    assert_eq!(second.sb().s_active(), 0);
}
