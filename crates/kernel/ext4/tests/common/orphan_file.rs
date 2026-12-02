//! One stock orphan-file fixture and its persistent-slot observer.

use alloc::sync::Arc;
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;

const SECTOR: u32 = 512;

pub fn build() -> Arc<dyn BlockDevice> {
    build_sized(32 * 1024 * 1024, None)
}

pub fn build_sized(image_bytes: u64, orphan_blocks: Option<u32>) -> Arc<dyn BlockDevice> {
    let mut path = std::env::temp_dir();
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    path.push(std::format!("oxide-orphan-file-{}-{id}.img", std::process::id()));
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(image_bytes).unwrap();
    let mut command = std::process::Command::new("mkfs.ext4");
    command.args(["-F", "-q", "-b", "1024", "-O", "orphan_file"]);
    if let Some(blocks) = orphan_blocks {
        command.args(["-E", &std::format!("orphan_file_size={blocks}")]);
    }
    let status = command.arg(&path).status().unwrap();
    assert!(status.success(), "mkfs.ext4 orphan_file failed");
    let image = std::fs::read(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    let cap = image.len() as u64 / u64::from(SECTOR);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: image, ..Default::default()
    };
    disk.submit_sync(&mut req).unwrap();
    disk
}

pub fn record(m: &ext4::Mount, disk: &dyn BlockDevice, ino: u32) -> Option<u64> {
    let bs = u64::from(m.sb.block_size);
    let file = m.read_inode(m.sb.orphan_file_inum).unwrap();
    let mut found = None;
    for (logical, physical, len, unwritten) in m.extent_map(file.ino).unwrap() {
        assert!(!unwritten);
        for offset in 0..u64::from(len).min(file.size.div_ceil(bs).saturating_sub(u64::from(logical))) {
            let block = physical + offset;
            let mut req = BlockRequest::new_read(block * bs / u64::from(SECTOR),
                (bs / u64::from(SECTOR)) as u32, SECTOR);
            disk.submit_sync(&mut req).unwrap();
            for (slot, bytes) in req.buffer[..bs as usize - 8].chunks_exact(4).enumerate() {
                if u32::from_le_bytes(bytes.try_into().unwrap()) == ino {
                    assert!(found.replace(block * bs + (slot * 4) as u64).is_none(), "duplicate persistent orphan record");
                }
            }
        }
    }
    found
}
