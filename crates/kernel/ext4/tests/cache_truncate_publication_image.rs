//! Truncate cancellation preserves dirty bytes; completion cannot refill a tail.
extern crate alloc;
mod common;
#[path = "cache_truncate_publication_image/quota.rs"]
mod quota;
use alloc::sync::Arc;
use vfs::fs::FileSystem;

const PG: u64 = hal::PAGE_SIZE_BYTES;

fn fixture() -> (Arc<ext4::rootfs::Ext4Mount>, Arc<vfs::SuperBlock>, vfs::InodeHold, u32) {
    let (mount, sb, inode, ino, _) = fixture_with_disk();
    (mount, sb, inode, ino)
}

fn fixture_with_disk() -> (Arc<ext4::rootfs::Ext4Mount>, Arc<vfs::SuperBlock>, vfs::InodeHold, u32, Arc<common::crash::CrashDisk>) {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open(disk.clone()).unwrap();
    let backend: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(backend.clone(), backend.root(), 0xcace, "ext4".into());
    let ino = fs.state().mount.create_file(2, b"truncate-cache", 0o600, 0, 0).unwrap();
    fs.state().mount.write_at(ino, 0, &alloc::vec![0x11; (PG * 3) as usize]).unwrap();
    let inode = fs.state().wrap_file(ino).unwrap();
    (fs, sb, inode, ino, disk)
}

fn resize(inode: &vfs::Inode, size: u64, setattr: bool) -> vfs::KResult<()> {
    let _writer = inode.inode_lock();
    if setattr {
        inode.setattr(&vfs::IDENTITY, &vfs::Iattr { valid: vfs::ATTR_SIZE, size, ..Default::default() })
    } else { inode.truncate(size) }
}

#[test]
fn failed_mapping_publication_preserves_dirty_tail_and_trailing_pages() {
    for setattr in [false, true] {
        let (fs, _sb, inode, ino) = fixture();
        let end = PG + 17;
        inode.write(end - 1, &[0x72]).unwrap();
        inode.write(end + 3, &[0x83]).unwrap();
        inode.write(PG * 2, &[0x94]).unwrap();
        fs.state().mount.fail_next_free_block_for_tests();
        assert_eq!(resize(&inode, end, setattr), Err(vfs::VfsError::Eio));
        assert_eq!(fs.state().mount.free_block_failure_count_for_tests(), 1);
        assert_eq!(inode.size(), PG * 3);
        assert_eq!(fs.state().mount.read_inode(ino).unwrap().size, PG * 3);
        for (offset, expected) in [(end - 1, 0x72), (end + 3, 0x83), (PG * 2, 0x94)] {
            let mut value = [0];
            assert_eq!(inode.read(offset, &mut value).unwrap(), 1);
            assert_eq!(value, [expected]);
        }
        resize(&inode, end, setattr).unwrap();
        resize(&inode, PG * 3, setattr).unwrap();
        let mut bytes = alloc::vec![0xff; (PG * 3 - end + 1) as usize];
        inode.read(end - 1, &mut bytes).unwrap();
        assert_eq!(bytes[0], 0x72);
        assert!(bytes[1..].iter().all(|byte| *byte == 0));
    }
}

#[test]
fn cold_partial_tail_is_not_filled_by_truncate_completion() {
    for setattr in [false, true] {
        let (_fs, _sb, inode, _) = fixture();
        let mapping = inode.i_mapping().unwrap();
        assert!(!mapping.mincore_page(PG));
        resize(&inode, PG + 17, setattr).unwrap();
        assert!(!mapping.mincore_page(PG), "teardown must not read or allocate a missing tail");
    }
}

#[test]
fn growth_zeroes_dirty_mapped_bytes_past_the_previous_eof() {
    for setattr in [false, true] {
        let (_fs, sb, inode, ino, disk) = fixture_with_disk();
        let old = PG + 17;
        resize(&inode, old, setattr).unwrap();
        let mapping = inode.i_mapping().unwrap();
        let frame = mapping.shared_frame(PG).unwrap().unwrap();
        mapping.page_mkwrite(&inode, PG).unwrap();
        let pointer = pmm::setup::frame_ptr(frame.pa).unwrap();
        // SAFETY: this counted shared frame models a writable last-page mapping;
        // the single-byte store remains in that page beyond the old byte EOF.
        unsafe { pointer.add(20).write(0xa9); }
        let new = PG + 128;
        resize(&inode, new, setattr).unwrap();
        let mut bytes = [0xff; 128];
        assert_eq!(inode.read(PG, &mut bytes).unwrap(), bytes.len());
        assert!(bytes[..17].iter().all(|&byte| byte == 0x11));
        assert!(bytes[17..].iter().all(|&byte| byte == 0), "post-EOF mapped bytes must not become file data");
        sb.sync_fs(true).unwrap();
        if frame.map_ref_held {
            // SAFETY: no PTE was installed; release the prospective shared mapping reference.
            unsafe { pmm::setup::dec_and_maybe_free_frame(frame.pa); }
        }
        let reopened = ext4::Mount::open(disk).unwrap();
        let raw = reopened.read_inode(ino).unwrap();
        assert_eq!(raw.size, new);
        let block = reopened.read_file_block(&raw, (PG / u64::from(reopened.sb.block_size)) as u32).unwrap();
        assert!(block[..17].iter().all(|&byte| byte == 0x11));
        assert!(block[17..128].iter().all(|&byte| byte == 0));
    }
}
