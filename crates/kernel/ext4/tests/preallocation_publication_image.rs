//! PA tails stay free on disk and reserved until their actual grant.
extern crate alloc;
mod common;

use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use block::{BlockDevice, BlockOp, BlockRequest};

struct Disk { inner: Arc<common::crash::CrashDisk>, discards: AtomicUsize }
impl BlockDevice for Disk {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn supports_discard(&self) -> bool { true }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::types::KResult<()> {
        if request.op == BlockOp::Discard { self.discards.fetch_add(1, Ordering::SeqCst); Ok(()) }
        else { self.inner.submit_sync(request) }
    }
    fn flush(&self) -> block::types::KResult<()> { self.inner.flush() }
}

fn check_media(bytes: &[u8], label: &str) {
    let path = std::env::temp_dir().join(format!("oxide-pa-publication-{}-{label}.img", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    let result = std::process::Command::new("e2fsck").args(["-f", "-n"]).arg(&path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(result.status.success(), "{}{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn same_transaction_append_consumes_free_disk_pa_without_tail_freeing() {
    common::boot_hosted_pmm();
    for (label, image) in [("plain", include_bytes!("mini.img").as_slice()),
        ("journal", include_bytes!("mini-j.img").as_slice())] {
        let disk = Arc::new(Disk { inner: common::crash::CrashDisk::new(image, 512), discards: AtomicUsize::new(0) });
        let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "discard").unwrap();
        let m = &fs.state().mount;
        let ino = m.create_file(2, b"append", 0o600, 0, 0).unwrap();
        let free = m.state_free_blocks();
        let bs = m.sb.block_size as usize;
        m.begin_batch();
        m.fail_next_free_block_for_tests();
        for value in 1..=5 { m.append_block(ino, &vec![value; bs]).unwrap(); }
        let raw = m.read_inode(ino).unwrap();
        assert_eq!(raw.i_blocks * 512, 5 * bs as u64);
        assert_eq!(m.state_free_blocks(), free - 5, "unused PA tails are not disk allocations");
        assert!(m.prealloc_free_blocks() > 0);
        let first = m.extent_map(ino).unwrap()[0].1;
        assert_eq!(m.free_block(first), Err(ext4::MountError::BlockIo), "append must not free its normalized tail");
        m.commit_batch().unwrap();
        assert_eq!(disk.discards.load(Ordering::SeqCst), 0);
        check_media(&disk.inner.snapshot(), label);
        m.truncate_inode(ino, raw.size).unwrap();
        assert!(m.prealloc_free_blocks() > 0, "the shared locality PA outlives one inode");
        m.commit_batch().unwrap();
        check_media(&disk.inner.snapshot(), label);
        for logical in 0..5 { assert_eq!(m.read_file_block(&raw, logical).unwrap()[0], (logical + 1) as u8); }
    }
}

#[test]
fn another_allocator_cannot_claim_a_free_disk_pa_tail() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini.img"), 512);
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let ino = m.create_file(2, b"reserved", 0o600, 0, 0).unwrap();
    let bs = m.sb.block_size as usize;
    m.begin_batch();
    m.append_block(ino, &vec![0x35; bs]).unwrap();
    let first = m.extent_map(ino).unwrap()[0].1;
    let tail = u64::from(m.prealloc_free_blocks());
    assert!(tail > 0);
    let other = m.alloc_block(0).unwrap();
    assert!(other < first + 1 || other > first + tail);
    m.append_block(ino, &vec![0x46; bs]).unwrap();
    let map = m.extent_map(ino).unwrap();
    assert_eq!(map[0].1, first);
    assert_eq!(map[0].2, 2, "second append consumes contiguous reserved tail");
    m.free_block(other).unwrap();
    m.truncate_inode(ino, 2 * bs as u64).unwrap();
    m.commit_batch().unwrap();
    check_media(&disk.snapshot(), "interleaved");
}
