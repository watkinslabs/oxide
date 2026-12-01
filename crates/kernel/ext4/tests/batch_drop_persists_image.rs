//! Final VFS deactivation persists a batched mount without an explicit sync.
//! Linux `generic_shutdown_super` reaches ext4 `put_super`; object destruction
//! is not a second teardown entry point.

extern crate alloc;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::{FsFlags, FsType};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;

fn fresh_disk() -> Arc<MemDisk<TaskList>> {
    let cap = (IMAGE.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: IMAGE.to_vec(), ..Default::default() };
    disk.submit_sync(&mut req).unwrap();
    disk
}

fn mount(disk: Arc<dyn BlockDevice>) -> Arc<vfs::SuperBlock> {
    let ty = FsType::new("ext4", ext4::EXT4_SUPER_MAGIC.into(), FsFlags::FS_REQUIRES_DEV,
        Box::new(|_, _, _, _, _, _| unreachable!()));
    ext4::rootfs::Ext4Mount::get_tree_bdev(ty, disk,
        vfs::new_encode_dev(vfs::mkdev(244, 116)).into(), "/dev/test".into(), "", 0).unwrap()
}

#[test]
fn batched_mutation_survives_final_vfs_deactivation_without_explicit_sync() {
    let disk = fresh_disk();
    let child = {
        let sb = mount(disk.clone() as Arc<dyn BlockDevice>);
        let st = sb.fs_info_as::<ext4::rootfs::RootfsState>().expect("ext4 s_fs_info");
        st.mount.begin_batch();
        // Session metadata staged into the running batch; NO sync_fs / commit_batch.
        let d = st.mount.create_dir(2, b"survivor", 0o755, 0, 0).expect("mkdir survivor");
        let child = st.mount.create_dir(d, b"leaf", 0o755, 0, 0).expect("mkdir leaf");
        drop(st);
        assert!(sb.deactivate_super(), "final active reference runs put_super");
        child
    };
    // Reopen: the batched-but-never-explicitly-synced tree must be on disk.
    let sb = mount(disk as Arc<dyn BlockDevice>);
    let st = sb.fs_info_as::<ext4::rootfs::RootfsState>().expect("ext4 s_fs_info");
    let got = st.mount.lookup_path(b"/survivor/leaf")
        .expect("batched metadata persisted across final VFS deactivation");
    assert_eq!(got, child, "same inode after remount");
    drop(st);
    assert!(sb.deactivate_super());
}
