//! Resident ext4 file pages reclaim through their PageMeta mapping owner.

extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;

const IMAGE: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;

#[test]
fn clean_file_lru_page_dispatches_to_its_exact_mapping() {
    common::boot_hosted_pmm();
    let cap = IMAGE.len() as u64 / u64::from(SECTOR);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    disk.submit_sync(&mut BlockRequest { op: BlockOp::Write, start_block: 0,
        len_blocks: cap as u32, buffer: IMAGE.to_vec(), ..Default::default() }).unwrap();
    let dev: Arc<dyn BlockDevice> = disk;
    let mount = ext4::rootfs::Ext4Mount::open(dev).unwrap();
    let fs: Arc<dyn FileSystem> = mount.clone();
    let sb = common::realize_sb(fs.clone(), fs.root(), 0x4455, String::from("ext4"));
    let ino = mount.state().lookup_path(b"/hello.txt").unwrap();
    let inode = mount.state().wrap_file(ino).unwrap();
    let mapping = inode.i_mapping().unwrap();
    let frame = mapping.shared_frame(0).unwrap().unwrap();
    assert!(mapping.mincore_page(0));
    let owner = pmm::setup::file_rmap_for_pa(frame.pa).expect("resident page mapping owner");
    assert!(Arc::ptr_eq(&owner, &inode.file_rmap()));
    if frame.map_ref_held {
        // SAFETY: no PTE was installed; release the prospective mapping reference.
        unsafe { pmm::setup::dec_and_maybe_free_frame(frame.pa); }
    }

    assert_eq!(pmm::shrinker::shrinker_scan(1), 1);
    assert!(!mapping.mincore_page(0));
    assert!(pmm::setup::file_rmap_for_pa(frame.pa).is_none());
    drop(sb);
}
