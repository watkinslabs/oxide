use alloc::sync::Arc;
use block::{BlockDevice, BlockRequest, MemDisk};
use crate::Mount;

const IMAGE: &[u8] = include_bytes!("../../../tests/mini.img");

fn mount_with_room() -> (Arc<MemDisk<sync::TaskList>>, Mount) {
    let sectors = IMAGE.len() as u64 / 512;
    let disk = MemDisk::new(512, sectors + 256);
    disk.submit_sync(&mut BlockRequest::new_write(0, sectors as u32, IMAGE.to_vec())).unwrap();
    let mount = Mount::open(disk.clone()).unwrap();
    (disk, mount)
}

fn mount_with_group_room() -> (Arc<MemDisk<sync::TaskList>>, Mount) {
    let sectors = IMAGE.len() as u64 / 512;
    let disk = MemDisk::new(512, 8193 * 2 + 8192 * 2);
    disk.submit_sync(&mut BlockRequest::new_write(0, sectors as u32, IMAGE.to_vec())).unwrap();
    let mount = Mount::open(disk.clone()).unwrap();
    mount.group_extend(8193).unwrap();
    (disk, mount)
}

fn next_group_input() -> vfs::Ext4NewGroupInput {
    vfs::Ext4NewGroupInput { group: 1, block_bitmap: 8202, inode_bitmap: 8203,
        inode_table: 8204, blocks_count: 8192, reserved_blocks: 0 }
}

#[test]
fn partial_final_group_extension_publishes_bitmap_descriptor_and_geometry_once() {
    let (disk, mount) = mount_with_room();
    let old_blocks = mount.blocks_count();
    let old_free = mount.state_free_blocks();
    let group = mount.group_count() - 1;
    let old_group_free = mount.group_desc(group).unwrap().free_clusters_count;
    let target = old_blocks + 32;
    mount.group_extend(target).unwrap();
    assert_eq!(mount.blocks_count(), target);
    assert_eq!(mount.state_free_blocks(), old_free + 32);
    assert_eq!(mount.group_desc(group).unwrap().free_clusters_count, old_group_free + 32);
    drop(mount);
    let reopened = Mount::open(disk).unwrap();
    assert_eq!(reopened.blocks_count(), target);
    assert_eq!(reopened.state_free_blocks(), old_free + 32);
    assert_eq!(reopened.group_desc(group).unwrap().free_clusters_count, old_group_free + 32);
    let mut reached_growth = false;
    for _ in 0..old_free + 1 {
        let block = reopened.alloc_block(0).unwrap();
        if block >= old_blocks { reached_growth = true; break; }
    }
    assert!(reached_growth, "allocator must consume the geometry published by resize");
}

#[test]
fn group_extension_refuses_shrink_cross_group_and_device_overrun() {
    let (_, mount) = mount_with_room();
    let old = mount.blocks_count();
    assert_eq!(mount.group_extend(0), Ok(()));
    assert_eq!(mount.group_extend(old), Ok(()));
    assert_eq!(mount.group_extend(old - 1), Err(crate::MountError::BadBlock));
    assert_eq!(mount.group_extend(old + 129), Err(crate::MountError::BadBlock));
    let group_end = u64::from(mount.sb.first_data_block)
        + u64::from(mount.group_count()) * u64::from(mount.sb.blocks_per_group);
    assert_eq!(mount.group_extend(group_end + 1), Err(crate::MountError::BadBlock));
}

#[test]
fn new_group_plan_owns_complete_preflight_geometry() {
    let (_, mount) = mount_with_group_room();
    let plan = mount.plan_new_group(next_group_input()).unwrap();
    assert_eq!(plan, super::NewGroupPlan { group: 1, start: 8193, end: 16385,
        block_bitmap: 8202, inode_bitmap: 8203, inode_table: 8204,
        inode_table_blocks: 32, blocks_count: 8192, free_blocks_count: 8149,
        reserved_blocks: 0, gdt_len: 128 });
}

#[test]
fn new_group_plan_rejects_every_metadata_overlap_before_publication() {
    let (_, mount) = mount_with_group_room();
    let valid = next_group_input();
    let bad = [
        vfs::Ext4NewGroupInput { group: 2, ..valid },
        vfs::Ext4NewGroupInput { reserved_blocks: 2000, ..valid },
        vfs::Ext4NewGroupInput { block_bitmap: 8193, ..valid },
        vfs::Ext4NewGroupInput { inode_bitmap: valid.block_bitmap, ..valid },
        vfs::Ext4NewGroupInput { block_bitmap: valid.inode_table, ..valid },
        vfs::Ext4NewGroupInput { inode_table: 16384, ..valid },
        vfs::Ext4NewGroupInput { blocks_count: 34, ..valid },
    ];
    for input in bad { assert_eq!(mount.plan_new_group(input), Err(crate::MountError::BadBlock)); }
    assert_eq!(mount.blocks_count(), 8193);
    assert_eq!(mount.group_count(), 1);
}

#[test]
fn group_add_publishes_initialized_group_as_one_live_geometry() {
    let (disk, mount) = mount_with_group_room();
    let old_free = mount.state_free_blocks();
    mount.group_add(next_group_input()).unwrap();
    assert_eq!(mount.blocks_count(), 16385);
    assert_eq!(mount.group_count(), 2);
    assert_eq!(mount.state_free_blocks(), old_free + 8149);
    let descriptor = mount.group_desc(1).unwrap();
    assert_eq!(descriptor.block_bitmap, 8202);
    assert_eq!(descriptor.inode_bitmap, 8203);
    assert_eq!(descriptor.inode_table, 8204);
    assert_eq!(descriptor.free_clusters_count, 8149);
    assert_eq!(descriptor.free_inodes_count, 128);
    let allocated = mount.alloc_block(8193).unwrap();
    assert!(allocated >= 8193);
    let inode = mount.alloc_inode(1).unwrap();
    assert!(inode > 128);
    let descriptor = mount.group_desc(1).unwrap();
    assert_eq!(descriptor.free_clusters_count, 8148);
    assert_eq!(descriptor.free_inodes_count, 127);
    drop(mount);
    let reopened = Mount::open(disk).unwrap();
    assert_eq!(reopened.blocks_count(), 16385);
    assert_eq!(reopened.group_count(), 2);
    assert_eq!(reopened.group_desc(1).unwrap(), descriptor);
}

#[test]
fn automatic_resize_consumes_one_reserved_descriptor_block() {
    let sectors = IMAGE.len() as u64 / 512;
    let target = 1 + 17 * 8192;
    let disk = MemDisk::<sync::TaskList>::new(512, target * 2);
    disk.submit_sync(&mut BlockRequest::new_write(0, sectors as u32, IMAGE.to_vec())).unwrap();
    let mount = Mount::open(disk.clone()).unwrap();
    mount.resize_fs(target).unwrap();
    assert_eq!(mount.group_count(), 17);
    assert_eq!(mount.group_desc(16).unwrap().block_bitmap, 131073);
    drop(mount);
    let reopened = Mount::open(disk).unwrap();
    assert_eq!(reopened.group_count(), 17);
    assert_eq!(reopened.sb.reserved_gdt_blocks, 6);
    assert_eq!(reopened.group_desc(16).unwrap().block_bitmap, 131073);
}

#[test]
fn new_group_failure_cuts_publish_only_old_geometry() {
    for cut in [0, 20, 52] {
        let (disk, mount) = mount_with_group_room();
        mount.fail_metadata_write_after_for_tests(cut);
        assert_eq!(mount.group_add(next_group_input()), Err(crate::MountError::BlockIo));
        assert_eq!(mount.blocks_count(), 8193);
        assert_eq!(mount.group_count(), 1);
        drop(mount);
        let reopened = Mount::open(disk).unwrap();
        assert_eq!(reopened.blocks_count(), 8193);
        assert_eq!(reopened.group_count(), 1);
    }
}

#[test]
fn concurrent_group_add_has_one_admitted_publisher() {
    let (_, mount) = mount_with_group_room();
    let mount = Arc::new(mount);
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let mut threads = std::vec::Vec::new();
    for _ in 0..2 {
        let mount = mount.clone();
        let barrier = barrier.clone();
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            mount.group_add(next_group_input())
        }));
    }
    barrier.wait();
    let mut results = threads.into_iter().map(|thread| thread.join().unwrap())
        .collect::<std::vec::Vec<_>>();
    results.sort_by_key(|result| result.is_err());
    assert_eq!(results[0], Ok(()));
    assert!(matches!(results[1], Err(crate::MountError::ResizeBusy | crate::MountError::BadBlock)));
    assert_eq!(mount.group_count(), 2);
}

#[test]
fn admitted_resize_reports_busy_to_another_context() {
    let (_, mount) = mount_with_group_room();
    let mount = Arc::new(mount);
    mount.resize_begin(false).unwrap();
    let other = mount.clone();
    assert_eq!(std::thread::spawn(move || other.group_add(next_group_input())).join().unwrap(),
        Err(crate::MountError::ResizeBusy));
    mount.resize_end();
    assert_eq!(mount.group_add(next_group_input()), Ok(()));
}

#[test]
fn resize_admission_preserves_error_order() {
    use crate::superblock::{COMPAT_RESIZE_INODE, COMPAT_SPARSE_SUPER2, EXT4_ERROR_FS};
    assert_eq!(super::resize_admission_decision(1, COMPAT_SPARSE_SUPER2, false,
        EXT4_ERROR_FS, true, true), Err(vfs::VfsError::Euclean));
    assert_eq!(super::resize_admission_decision(1, COMPAT_RESIZE_INODE
        | COMPAT_SPARSE_SUPER2, false, EXT4_ERROR_FS, true, true), Err(vfs::VfsError::Eperm));
    assert_eq!(super::resize_admission_decision(1, COMPAT_RESIZE_INODE
        | COMPAT_SPARSE_SUPER2, true, EXT4_ERROR_FS, true, true), Err(vfs::VfsError::Eperm));
    assert_eq!(super::resize_admission_decision(1, COMPAT_RESIZE_INODE
        | COMPAT_SPARSE_SUPER2, true, 0, true, true), Err(vfs::VfsError::Eopnotsupp));
    assert_eq!(super::resize_admission_decision(1, COMPAT_RESIZE_INODE,
        true, 0, true, true), Err(vfs::VfsError::Eopnotsupp));
    assert_eq!(super::resize_admission_decision(1, COMPAT_RESIZE_INODE,
        true, 0, true, false), Ok(()));
}
