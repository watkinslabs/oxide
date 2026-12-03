//! Direct-I/O completion must not replace a live buffered EOF with stale disk size.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{ActiveSuper, Dentry, File, OpenFlags};

const IMAGE: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;

fn open() -> (Arc<ext4::rootfs::Ext4Mount>, ActiveSuper) {
    let cap = IMAGE.len() as u64 / u64::from(SECTOR);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    disk.submit_sync(&mut BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: IMAGE.to_vec(), ..Default::default()
    }).unwrap();
    let dev: Arc<dyn BlockDevice> = disk;
    let mount = ext4::rootfs::Ext4Mount::open(dev).unwrap();
    let fs: Arc<dyn FileSystem> = mount.clone();
    let root = fs.root();
    let sb = ActiveSuper::from_legacy_mount(||
        Ok(common::realize_sb(fs.clone(), root, 0xE471_1614, String::from("ext4")))).unwrap();
    (mount, sb)
}

#[test]
fn disjoint_direct_overwrite_preserves_buffered_growth() {
    common::boot_hosted_pmm();
    let (mount, _sb) = open();
    let st = mount.state();
    let root = st.lookup_path(b"/").expect("root");
    let ino = st.mount.create_file(root, b"dio-size.bin", 0o644, 0, 0).expect("create");
    let inode = st.wrap_file(ino).expect("wrap");
    let bs = st.mount.sb.block_size as usize;

    assert_eq!(inode.write(0, &alloc::vec![0x11; 2 * bs]).expect("seed"), 2 * bs);
    inode.i_mapping().unwrap().writeback().expect("seed writeback");

    let growth_off = 4 * bs;
    assert_eq!(inode.write(growth_off as u64, &alloc::vec![0x22; bs]).expect("buffered growth"), bs);
    assert_eq!(inode.size(), (5 * bs) as u64, "buffered EOF is live before writeback");

    let direct = File::new(Arc::clone(&inode), Dentry::new_root(Arc::clone(&inode)),
        OpenFlags::O_RDWR | OpenFlags::O_DIRECT);
    assert_eq!(direct.pwrite(&alloc::vec![0x33; bs], 0).expect("disjoint direct overwrite"), bs);
    assert_eq!(inode.size(), (5 * bs) as u64,
        "direct completion cannot replace live EOF with stale on-disk size");
}
