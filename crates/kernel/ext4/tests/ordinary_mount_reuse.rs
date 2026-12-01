//! A second ordinary mount must not replay or close a live ext4 journal.
extern crate alloc;
mod common;
#[path = "ordinary_mount_reuse/shutdown.rs"]
mod shutdown;

use common::crash::CrashDisk;
use ext4::rootfs::Ext4Mount;
use std::sync::{Arc, Barrier, atomic::{AtomicUsize, Ordering}};
use vfs::{FileSystemType, SuperBlock, VfsError};
use vfs::fs::{FsFlags, FsType, get_tree_bdev};

fn fs_type(name: &str) -> Arc<dyn FileSystemType> {
    FsType::new(name, ext4::EXT4_SUPER_MAGIC as u64, FsFlags::FS_REQUIRES_DEV,
        Box::new(|_, _, _, _, _, _| unreachable!()))
}

fn disk_state(disk: &CrashDisk) -> (bool, u16) {
    let bytes = disk.snapshot();
    let sb = &bytes[1024..2048];
    let incompat = u32::from_le_bytes(sb[96..100].try_into().unwrap());
    (incompat & ext4::superblock::INCOMPAT_RECOVER != 0,
     u16::from_le_bytes(sb[52..54].try_into().unwrap()))
}

#[test]
fn concurrent_mounts_open_disk_once_until_the_final_detach() {
    let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let key = u64::from(vfs::mkdev(241, 19));
    let dev_t = u64::from(vfs::new_encode_dev(key as u32));
    let initial = disk_state(&disk);
    let starts = AtomicUsize::new(0);
    let barrier = Barrier::new(2);
    let mount = |ty, flags| -> vfs::KResult<Arc<SuperBlock>> {
        get_tree_bdev(ty, key, "disk".into(), flags, || {
            starts.fetch_add(1, Ordering::Relaxed);
            Ok((Ext4Mount::open_with_type(disk.clone(), Some(dev_t), "", None)?, None))
        })
    };
    let open = || { barrier.wait(); mount(fs_type("ext4"), 0).unwrap() };
    let (first, second) = std::thread::scope(|scope| {
        let other = scope.spawn(open);
        (open(), other.join().unwrap())
    });
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(starts.load(Ordering::Relaxed), 1);
    let active = (true, initial.1 + 1);
    assert_eq!(disk_state(&disk), active);
    let mount_ext = |name: &str, data, flags| Ext4Mount::get_tree_bdev(fs_type(name), disk.clone(),
        dev_t, "the-same-device".into(), data, flags);
    for (ty, data, flags, err) in [
        ("ext3", "", 0, VfsError::Ebusy),
        ("ext4", "", vfs::superblock::SB_RDONLY, VfsError::Ebusy),
        ("ext4", "errors=invalid", 0, VfsError::Einval),
    ] {
        assert!(matches!(mount_ext(ty, data, flags), Err(e) if e == err));
    }
    let options = first.show_options();
    let valid = mount_ext("ext4", "errors=panic", 0).unwrap();
    assert!(Arc::ptr_eq(&first, &valid));
    assert_eq!(valid.show_options(), options);
    assert!(!valid.deactivate_super());
    assert_eq!(starts.load(Ordering::Relaxed), 1);
    assert_eq!(first.s_active(), 2);
    assert!(!second.deactivate_super());
    assert_eq!(disk_state(&disk), active);
    assert!(first.deactivate_super());
    assert_eq!(disk_state(&disk), (false, active.1));
    let reopened = mount(fs_type("ext4"), 0).unwrap();
    assert_eq!(starts.load(Ordering::Relaxed), 2);
    assert_eq!(disk_state(&disk), (true, active.1 + 1));
    assert!(reopened.deactivate_super());
}

#[test]
fn boot_then_userspace_mount_reuses_root_inode_device_and_journal() {
    let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let key = vfs::mkdev(241, 73);
    let encoded = vfs::new_encode_dev(key).into();
    let open = |source: &str| Ext4Mount::get_tree_bdev(fs_type("ext4"), disk.clone(),
        encoded, source.into(), "", 0).unwrap();
    let boot = open("/dev/vda1");
    ext4::rootfs::publish_boot_root(&boot).unwrap();
    let initial = disk_state(&disk);
    let second = open("/dev/disk/by-label/oxide");
    assert!(Arc::ptr_eq(&boot, &second));
    assert_eq!(second.s_dev, u64::from(key));
    assert!(Arc::ptr_eq(&second.s_root_inode().unwrap(), &ext4::rootfs::wrap_any_ino(2).unwrap()));
    assert_eq!(disk_state(&disk), initial);
    assert!(!second.deactivate_super());
    assert_eq!(disk_state(&disk), initial);
    assert!(boot.deactivate_super());
}

#[test]
fn concurrent_same_name_mkdirs_have_one_winner() {
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let dev = u64::from(vfs::new_encode_dev(vfs::mkdev(241, 74)));
    let sb = Ext4Mount::get_tree_bdev(fs_type("ext4"), disk, dev, "same-name".into(), "", 0).unwrap();
    let root = sb.s_root_inode().unwrap();
    let file = vfs::File::new(root.clone(), vfs::Dentry::new_root(root), vfs::OpenFlags::O_RDONLY);
    let barrier = Barrier::new(8);
    let results = std::thread::scope(|scope| {
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let file = file.clone();
            let barrier = &barrier;
            tasks.push(scope.spawn(move || {
                let path = vfs::VfsPath::from_file(&file);
                barrier.wait();
                vfs::vfs_mkdir_at(&path, "fontconfig", 0o700, &vfs::CreateCtx::root()).map(|_| ())
            }));
        }
        tasks.into_iter().map(|task| task.join().unwrap()).collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(results.iter().filter(|result| matches!(result, Err(VfsError::Eexist))).count(), 7);
    assert!(sb.deactivate_super());
}

#[test]
fn concurrent_same_name_open_create_has_one_creator() {
    common::boot_hosted_pmm();
    let disk = CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let dev = u64::from(vfs::new_encode_dev(vfs::mkdev(241, 75)));
    let sb = Ext4Mount::get_tree_bdev(fs_type("ext4"), disk, dev, "open-race".into(), "", 0).unwrap();
    let root = sb.s_root_inode().unwrap();
    let file = vfs::File::new(root.clone(), vfs::Dentry::new_root(root), vfs::OpenFlags::O_RDONLY);
    let barrier = Barrier::new(8);
    let results = std::thread::scope(|scope| {
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let file = file.clone();
            let barrier = &barrier;
            tasks.push(scope.spawn(move || {
                let path = vfs::VfsPath::from_file(&file);
                barrier.wait();
                vfs::vfs_open_create_at(
                    &path, "shared", 0o600, &vfs::CreateCtx::root(), false,
                ).map(|(inode, _, created)| (Arc::as_ptr(&inode) as usize, created))
            }));
        }
        tasks.into_iter().map(|task| task.join().unwrap().unwrap()).collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|(_, created)| *created).count(), 1);
    assert!(results.iter().all(|(inode, _)| *inode == results[0].0));
    assert!(sb.deactivate_super());
}
