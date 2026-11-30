//! A former xattr metadata block becomes ordinary file data across commits.
use alloc::{string::String, sync::Arc, vec, vec::Vec};
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use crate::{inode, Mount};

fn snapshot(disk: &dyn BlockDevice) -> Vec<u8> {
    let mut request = BlockRequest { op: BlockOp::Read, start_block: 0,
        len_blocks: disk.capacity_blocks() as u32,
        buffer: vec![0; (disk.capacity_blocks() * u64::from(disk.block_size())) as usize], ..Default::default() };
    disk.submit_sync(&mut request).unwrap();
    request.buffer
}

fn check_media(disk: &dyn BlockDevice, label: &str) {
    let path = std::env::temp_dir().join(alloc::format!("oxide-revoke-{}-{label}.img", std::process::id()));
    std::fs::write(&path, snapshot(disk)).unwrap();
    let result = std::process::Command::new("e2fsck").args(["-f", "-n"]).arg(&path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(result.status.success(), "{}{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

fn reused_block() -> (Mount, Arc<MemDisk<sync::TaskList>>, u32, Vec<u8>) {
    let image = include_bytes!("../../../../tests/mini-j.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, (image.len() / 512) as u32, image.to_vec())).unwrap();
    let mount = Mount::open(disk.clone()).unwrap();
    mount.mark_state_dirty().unwrap();
    mount.begin_batch();
    let attr = mount.create_file(2, b"former-metadata", 0o600, 0, 0).unwrap();
    let data = mount.create_file(2, b"new-data", 0o600, 0, 0).unwrap();
    mount.store_xattrs(attr, &[("user.large".into(), vec![0x43; 300])]).unwrap();
    let (raw, _) = mount.read_inode_bytes(attr).unwrap();
    let block = u64::from(u32::from_le_bytes(raw[0x68..0x6c].try_into().unwrap()));
    assert_ne!(block, 0);
    mount.commit_batch_inner().unwrap();
    mount.store_xattrs(attr, &[]).unwrap();
    mount.commit_batch_inner().unwrap();
    // Deterministic fixture placement uses the real allocation-bitmap owner
    // so this exact retired metadata LBA backs the new inode's first extent.
    mount.set_assigned_blocks(block, 1, true).unwrap();
    let bytes = vec![0xa6; mount.sb.block_size as usize];
    mount.write_data_byte_range(crate::DataMode::Ordered, block * u64::from(mount.sb.block_size), &bytes).unwrap();
    let (mut raw, _) = mount.read_inode_bytes(data).unwrap();
    let root: &mut [u8; inode::I_BLOCK_LEN] = (&mut raw[0x28..0x28 + inode::I_BLOCK_LEN]).try_into().unwrap();
    let mut header = inode::parse_extent_header(root).unwrap();
    header.entries = 1;
    inode::write_extent_header(root, &header);
    inode::write_inline_extent(root, 0, &inode::Extent { block: 0, len: 1,
        start_hi: (block >> 32) as u16, start_lo: block as u32 });
    raw[4..8].copy_from_slice(&mount.sb.block_size.to_le_bytes());
    inode::set_i_blocks(&mut raw, &mount.sb, u64::from(mount.sb.sectors_per_block())).unwrap();
    mount.write_inode_bytes(data, &raw).unwrap();
    mount.commit_batch_inner().unwrap();
    disk.flush().unwrap();
    (mount, disk, data, bytes)
}

#[test]
fn metadata_reuse_checkpoint_never_overwrites_new_file_data() {
    let (mount, disk, data, expected) = reused_block();
    mount.checkpoint_pending().unwrap();
    assert_eq!(mount.read_file_block(&mount.read_inode(data).unwrap(), 0).unwrap(), expected);
    mount.mark_state_clean().unwrap();
    check_media(disk.as_ref(), "checkpoint");
}

#[test]
fn metadata_reuse_crash_replay_never_overwrites_new_file_data() {
    let (_old_mount, disk, data, expected) = reused_block();
    let bytes = snapshot(disk.as_ref());
    let crashed = MemDisk::<sync::TaskList>::new(512, bytes.len() as u64 / 512);
    crashed.submit_sync(&mut BlockRequest::new_write(0, (bytes.len() / 512) as u32, bytes)).unwrap();
    let recovered = Mount::open(crashed.clone()).unwrap();
    assert_eq!(recovered.read_file_block(&recovered.read_inode(data).unwrap(), 0).unwrap(), expected);
    recovered.mark_state_clean().unwrap();
    check_media(crashed.as_ref(), "replay");
}
