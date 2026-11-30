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
    pub(super) disk: Arc<dyn BlockDevice>,
    pub(super) fs: Arc<ext4::rootfs::Ext4Mount>,
    pub(super) sb: Arc<SuperBlock>,
}

// This is an uncommitted journalled operation contract. Failed cleanup poisons
// live allocation state; only an independent recovery can establish disk safety.
pub(super) fn assert_aborted_durable_baseline(
    disk: &Arc<dyn BlockDevice>, baseline: &[u8], m: &ext4::rootfs::Ext4Mount,
    sb: &SuperBlock, qid: Kqid, ino: u32, before_free: u64,
    before_raw: &ext4::Inode, before_q: u64,
) -> Recovered {
    assert_eq!(m.state().mount.free_block_failure_count_for_tests(), 1,
        "the injected cleanup free failure must actually fire");
    assert!(matches!(m.state().mount.write_at(ino, 0, &[0xEE]),
        Err(ext4::MountError::JournalAborted | ext4::MountError::ReadOnly)),
        "unanchored cleanup failure must close mutation admission");
    assert!(sb.sync_fs(true).is_err(), "aborted transaction must not sync successfully");
    // Snapshot while the failed mount still exists: shutdown must not be the
    // mechanism that repairs or hides the incomplete transaction.
    let physical = snapshot(disk);
    let (expected, expected_sb) = mount_result(shared_disk_from(baseline.to_vec())).unwrap();
    let recovered_disk = shared_disk_from(physical);
    let (recovered, recovered_sb) = mount_result(recovered_disk.clone()).unwrap();
    let raw = recovered.state().mount.read_inode(ino).expect("recovered inode");
    assert_eq!(raw.i_blocks, before_raw.i_blocks);
    assert_eq!(raw.size, before_raw.size);
    assert_eq!(raw.i_block, before_raw.i_block);
    assert_eq!(recovered.state().mount.state_free_blocks(), before_free);
    assert_eq!(vfs::quota_getquota(&recovered_sb, qid).unwrap().dqb_curspace, before_q);
    assert_eq!(recovered.state().mount.extent_map(ino).unwrap(),
        expected.state().mount.extent_map(ino).unwrap());
    assert_eq!(vfs::quota_getquota(&expected_sb, qid).unwrap().dqb_curspace, before_q);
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
    Recovered { disk: recovered_disk, fs: recovered, sb: recovered_sb }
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
