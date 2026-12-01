use super::*;

pub(super) fn snapshot(disk: &Arc<dyn BlockDevice>) -> Vec<u8> {
    let sectors = disk.capacity_blocks();
    let mut request = BlockRequest { op: BlockOp::Read, start_block: 0,
        len_blocks: u32::try_from(sectors).unwrap(),
        buffer: vec![0; sectors as usize * SECTOR as usize], ..Default::default() };
    disk.submit_sync(&mut request).expect("snapshot physical media");
    request.buffer
}

pub(super) struct Recovered {
    pub(super) fs: Arc<ext4::rootfs::Ext4Mount>,
    sb: Arc<SuperBlock>,
}

/// Compare the independently replayed physical image with the checkpointed
/// baseline after a failed operation whose transaction remains recoverable.
pub(super) fn assert_recovered_durable_baseline(
    disk: &Arc<dyn BlockDevice>, baseline: &[u8], qid: Kqid, ino: u32,
    before_free: u64, before_raw: &ext4::Inode, before_q: u64,
) -> Recovered {
    let recovered = assert_recovered_matches(disk, baseline, qid, ino);
    let raw = recovered.fs.state().mount.read_inode(ino).expect("recovered inode");
    assert_eq!(raw.i_blocks, before_raw.i_blocks);
    assert_eq!(raw.size, before_raw.size);
    assert_eq!(raw.i_block, before_raw.i_block);
    assert_eq!(recovered.fs.state().mount.state_free_blocks(), before_free);
    assert_eq!(vfs::quota_getquota(&recovered.sb, qid).unwrap().dqb_curspace, before_q);
    recovered
}

/// Compare independently replayed physical media with an independently built
/// expected image, then checkpoint and check the recovered result.
pub(super) fn assert_recovered_matches(
    disk: &Arc<dyn BlockDevice>, expected_image: &[u8], qid: Kqid, ino: u32,
) -> Recovered {
    // Snapshot while the failed mount still exists: shutdown must not be the
    // mechanism that repairs or hides the incomplete transaction.
    let physical = snapshot(disk);
    let (expected, expected_sb) = mount_result(shared_disk_from(expected_image.to_vec())).unwrap();
    let recovered_disk = shared_disk_from(physical);
    let (recovered, recovered_sb) = mount_result(recovered_disk.clone()).unwrap();
    let raw = recovered.state().mount.read_inode(ino).expect("recovered inode");
    let expected_raw = expected.state().mount.read_inode(ino).expect("expected inode");
    assert_eq!(raw.i_blocks, expected_raw.i_blocks);
    assert_eq!(raw.size, expected_raw.size);
    assert_eq!(raw.i_block, expected_raw.i_block);
    assert_eq!(recovered.state().mount.state_free_blocks(), expected.state().mount.state_free_blocks());
    assert_eq!(vfs::quota_getquota(&recovered_sb, qid).unwrap(),
        vfs::quota_getquota(&expected_sb, qid).unwrap());
    assert_eq!(recovered.state().mount.extent_map(ino).unwrap(),
        expected.state().mount.extent_map(ino).unwrap());
    let expected_attrs = vfs::SimpleXattrs::new();
    let recovered_attrs = vfs::SimpleXattrs::new();
    expected.state().mount.load_xattrs(ino, &expected_attrs).unwrap();
    recovered.state().mount.load_xattrs(ino, &recovered_attrs).unwrap();
    assert_eq!(recovered_attrs.list_names(), expected_attrs.list_names());
    for name in expected_attrs.list_names() {
        assert_eq!(recovered_attrs.get(&name), expected_attrs.get(&name));
    }
    recovered_sb.sync_fs(true).expect("checkpoint independently recovered image");
    check_media(&snapshot(&recovered_disk), ino);
    Recovered { fs: recovered, sb: recovered_sb }
}

pub(super) fn check_media(bytes: &[u8], ino: u32) {
    let path = std::env::temp_dir().join(format!("oxide-quota-abort-{}-{ino}-{:?}.img",
        std::process::id(), std::thread::current().id()));
    std::fs::write(&path, bytes).unwrap();
    let output = std::process::Command::new("e2fsck").args(["-f", "-n"])
        .arg(&path).output();
    std::fs::remove_file(&path).unwrap();
    let output = output.expect("run independent filesystem checker");
    assert!(output.status.success(), "{}{}", String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}
