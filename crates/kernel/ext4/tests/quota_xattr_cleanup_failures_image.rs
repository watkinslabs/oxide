extern crate alloc;
mod common;
#[path = "quota_cleanup_failures_image/abort.rs"]
mod abort;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Kqid, SuperBlock};

const SECTOR: u32 = 512;

fn shared_disk_from(image: Vec<u8>) -> Arc<dyn BlockDevice> {
    let cap = (image.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: image, ..Default::default() };
    disk.submit_sync(&mut req).expect("seed memdisk");
    disk
}

fn seeded_quota_disk() -> Arc<dyn BlockDevice> {
    shared_disk_from(common::project_quota::image())
}

fn mount_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A9, String::from("ext4"))?;
    Ok((m, sb))
}

fn file_acl(ino_bytes: &[u8]) -> u64 {
    let lo = u32::from_le_bytes([ino_bytes[0x68], ino_bytes[0x69], ino_bytes[0x6A], ino_bytes[0x6B]]) as u64;
    let hi = u16::from_le_bytes([ino_bytes[0x76], ino_bytes[0x77]]) as u64;
    lo | (hi << 32)
}

fn compatible_features(disk: &Arc<dyn BlockDevice>) -> u32 {
    let byte = ext4::superblock::SUPERBLOCK_OFFSET + ext4::superblock::SB_OFF_FEATURE_COMPAT as u64;
    let mut request = BlockRequest::new_read(byte / u64::from(SECTOR), 1, SECTOR);
    disk.submit_sync(&mut request).unwrap();
    let offset = (byte % u64::from(SECTOR)) as usize;
    u32::from_le_bytes(request.buffer[offset..offset + 4].try_into().unwrap())
}

fn retry_recovered_xattr(recovery: abort::recovery::Recovered, ino: u32, value: &[u8],
    qid: Kqid, before_sectors: u64, before_quota: u64) {
    let inode = recovery.fs.state().wrap_file(ino).unwrap();
    inode.setxattr("user.big", value.to_vec(), false, false).expect("recovered mount accepts retry");
    assert_eq!(inode.getxattr("user.big"), Ok(value.to_vec()));
    let bs = u64::from(recovery.fs.state().mount.sb.block_size);
    assert_eq!(recovery.fs.state().mount.read_inode(ino).unwrap().i_blocks, before_sectors + bs / 512);
    assert_eq!(vfs::quota_getquota(&recovery.sb, qid).unwrap().dqb_curspace, before_quota + bs);
    recovery.sb.sync_fs(true).unwrap();
    abort::check_media(&abort::snapshot(&recovery.disk), ino);
}

#[test]
fn xattr_shrink_free_failure_preserves_quota_and_xattr_state() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/xattr-free-fail-state.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let value = vec![0xD4; 300];

    inode.setxattr("user.big", value.clone(), false, false).expect("create external xattr");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let (before_bytes, _) = m.state().mount.read_inode_bytes(ino).expect("inode bytes before");
    let before_acl = file_acl(&before_bytes);
    let before_free = m.state().mount.state_free_blocks();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    assert!(before_acl != 0);
    sb.sync_fs(true).expect("checkpoint the existing xattr before failure");
    abort::check_media(&abort::snapshot(&disk), ino);

    m.state().mount.fail_next_free_block_for_tests();
    let err = inode.removexattr("user.big").expect_err("injected block-free failure");

    assert_eq!(err, vfs::XattrError::Fs(vfs::VfsError::Eio));
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    let (after_bytes, _) = m.state().mount.read_inode_bytes(ino).expect("inode bytes after");
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(file_acl(&after_bytes), before_acl);
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after").dqb_curspace, before_q.dqb_curspace);
    assert_eq!(inode.getxattr("user.big").expect("xattr cache after"), value);
    assert_eq!(m.state().mount.free_block_failure_count_for_tests(), 1);
    sb.sync_fs(true).unwrap();
    drop((inode, sb, m));
    let (m, sb) = mount_result(disk.clone()).unwrap();
    assert_eq!(m.state().mount.read_inode(ino).unwrap().i_blocks, before_raw.i_blocks);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, before_q.dqb_curspace);
    let reopened = m.state().wrap_file(ino).unwrap();
    assert_eq!(reopened.getxattr("user.big").unwrap(), value);
    let bs = u64::from(m.state().mount.sb.block_size);
    reopened.removexattr("user.big").expect("retry after recoverable preparation failure");
    assert_eq!(reopened.getxattr("user.big"), Err(vfs::XattrError::NotFound));
    assert_eq!(m.state().mount.read_inode(ino).unwrap().i_blocks, before_raw.i_blocks - bs / 512);
    assert_eq!(m.state().mount.state_free_blocks(), before_free + 1);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, before_q.dqb_curspace - bs);
    sb.sync_fs(true).unwrap();
    abort::check_media(&abort::snapshot(&disk), ino);
    drop((reopened, sb, m));
    let (m, sb) = mount_result(disk).unwrap();
    assert_eq!(m.state().mount.read_inode(ino).unwrap().i_blocks, before_raw.i_blocks - bs / 512);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, before_q.dqb_curspace - bs);
    assert_eq!(m.state().wrap_file(ino).unwrap().getxattr("user.big"), Err(vfs::XattrError::NotFound));
}

#[test]
fn unpublished_xattr_inode_failure_and_cleanup_abort_preserve_durable_baseline() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/xattr-create-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let value = vec![0xC7; 300];
    sb.sync_fs(true).expect("checkpoint before injected failure");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let (before_bytes, _) = m.state().mount.read_inode_bytes(ino).expect("inode bytes before");
    let before_free = m.state().mount.state_free_blocks();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    assert_eq!(file_acl(&before_bytes), 0);
    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);

    m.state().mount.fail_next_inode_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = inode.setxattr("user.big", value.clone(), false, false).expect_err("injected inode write and cleanup free failure");

    assert_eq!(err, vfs::XattrError::Fs(vfs::VfsError::Eio));
    assert_eq!(inode.getxattr("user.big"), Err(vfs::XattrError::NotFound));
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    let (after_bytes, _) = m.state().mount.read_inode_bytes(ino).expect("inode bytes after");
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(file_acl(&after_bytes), 0);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    let recovered = abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino,
        before_free, &before_raw, before_q.dqb_curspace);
    retry_recovered_xattr(recovered, ino, &value, qid, before_raw.i_blocks, before_q.dqb_curspace);
}

#[test]
fn unpublished_xattr_metadata_failure_and_cleanup_abort_preserve_durable_baseline() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/xattr-create-block-write-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let value = vec![0xB6; 300];
    sb.sync_fs(true).expect("checkpoint before injected failure");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let (before_bytes, _) = m.state().mount.read_inode_bytes(ino).expect("inode bytes before");
    let before_free = m.state().mount.state_free_blocks();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    assert_eq!(file_acl(&before_bytes), 0);
    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);

    m.state().mount.fail_metadata_write_after_for_tests(3);
    m.state().mount.fail_next_free_block_for_tests();
    let err = inode.setxattr("user.big", value.clone(), false, false).expect_err("injected xattr block write and cleanup free failure");

    assert_eq!(err, vfs::XattrError::Fs(vfs::VfsError::Eio));
    assert_eq!(inode.getxattr("user.big"), Err(vfs::XattrError::NotFound));
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    let (after_bytes, _) = m.state().mount.read_inode_bytes(ino).expect("inode bytes after");
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(file_acl(&after_bytes), 0);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    let recovered = abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino,
        before_free, &before_raw, before_q.dqb_curspace);
    retry_recovered_xattr(recovered, ino, &value, qid, before_raw.i_blocks, before_q.dqb_curspace);
}

#[test]
fn first_ibody_xattr_feature_joins_parent_preparation_and_persists() {
    common::boot_hosted_pmm();
    for (block_size, metadata_csum) in [(1024, false), (4096, true)] {
    let disk = shared_disk_from(common::project_quota::image_with(block_size, metadata_csum));
    let (m, sb) = mount_result(disk.clone()).unwrap();
    let inode = m.state().create_at(b"/first-ibody-xattr", 0o600).unwrap();
    let ino = inode.ino() as u32;
    let qid = Kqid::project(0);
    sb.sync_fs(true).unwrap();
    let before = compatible_features(&disk);
    assert_eq!(before & ext4::superblock::COMPAT_EXT_ATTR, 0);
    let quota = vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace;
    for late in [false, true] {
        if late { m.state().mount.fail_metadata_write_after_for_tests(1); }
        else { m.state().mount.fail_next_inode_write_for_tests(); }
        assert_eq!(inode.setxattr("user.small", vec![0x61; 16], false, false),
            Err(vfs::XattrError::Fs(vfs::VfsError::Eio)));
        assert_eq!(inode.getxattr("user.small"), Err(vfs::XattrError::NotFound));
        sb.sync_fs(true).unwrap();
        assert_eq!(compatible_features(&disk), before, "failed preparation cannot publish another range");
    }
    inode.setxattr("user.small", vec![0x61; 16], false, false).unwrap();
    assert_eq!(file_acl(&m.state().mount.read_inode_bytes(ino).unwrap().0), 0, "ibody-only path");
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, quota);
    sb.sync_fs(true).unwrap();
    assert_eq!(compatible_features(&disk), before | ext4::superblock::COMPAT_EXT_ATTR);
    abort::check_media(&abort::snapshot(&disk), ino);
    drop((inode, sb, m));
    let (m, _sb) = mount_result(disk).unwrap();
    assert_eq!(m.state().wrap_file(ino).unwrap().getxattr("user.small"), Ok(vec![0x61; 16]));
    }
}

#[test]
fn concurrent_first_xattrs_compose_superblock_feature_and_quota_updates() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).unwrap();
    let files = [b"/feature-a".as_slice(), b"/feature-b".as_slice()].map(|name|
        m.state().create_at(name, 0o600).unwrap());
    let inos = files.each_ref().map(|file| file.ino() as u32);
    sb.sync_fs(true).unwrap();
    let before = compatible_features(&disk);
    assert_eq!(before & ext4::superblock::COMPAT_EXT_ATTR, 0);
    let qid = Kqid::project(0);
    let quota = vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace;
    let free = m.state().mount.state_free_blocks();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let jobs: Vec<_> = files.into_iter().enumerate().map(|(index, file)| {
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            file.setxattr("user.first", vec![0x70 + index as u8; 300], false, false).unwrap();
        })
    }).collect();
    for job in jobs { job.join().unwrap(); }
    let bs = u64::from(m.state().mount.sb.block_size);
    assert_eq!(m.state().mount.state_free_blocks(), free - 2);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, quota + 2 * bs);
    sb.sync_fs(true).unwrap();
    assert_eq!(compatible_features(&disk), before | ext4::superblock::COMPAT_EXT_ATTR);
    abort::check_media(&abort::snapshot(&disk), inos[0]);
    drop((sb, m));
    let (m, _sb) = mount_result(disk).unwrap();
    for (index, ino) in inos.into_iter().enumerate() {
        assert_eq!(m.state().wrap_file(ino).unwrap().getxattr("user.first"), Ok(vec![0x70 + index as u8; 300]));
    }
}
