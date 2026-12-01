use super::*;

pub(crate) fn snapshot(disk: &Arc<dyn BlockDevice>) -> Vec<u8> {
    common::project_quota::snapshot(disk)
}

#[allow(dead_code)] // Shared by test binaries that inspect different recovery facets.
pub(crate) struct Recovered {
    pub(crate) fs: Arc<ext4::rootfs::Ext4Mount>,
    pub(crate) sb: Arc<SuperBlock>,
    pub(crate) disk: Arc<dyn BlockDevice>,
}

/// Compare the independently replayed physical image with the checkpointed
/// baseline after a failed operation whose transaction remains recoverable.
#[allow(dead_code)] // Shared source: not every test binary needs inode-state comparison.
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
#[allow(dead_code)] // Shared source: qtree-only binaries use non-provisioning enumeration.
pub(super) fn assert_recovered_matches(
    disk: &Arc<dyn BlockDevice>, expected_image: &[u8], qid: Kqid, ino: u32,
) -> Recovered {
    assert_recovered_with(disk, expected_image, ino, |expected, recovered| {
        assert_eq!(vfs::quota_getquota(recovered, qid).unwrap(),
            vfs::quota_getquota(expected, qid).unwrap());
    })
}

/// Compare qtree enumeration without acquiring (and therefore provisioning)
/// the queried dquot on either independently reopened image.
#[allow(dead_code)] // Shared source: inode-only binaries do not enumerate the qtree.
pub(super) fn assert_recovered_tree_matches(
    disk: &Arc<dyn BlockDevice>, expected_image: &[u8], start: Kqid, ino: u32,
) -> Recovered {
    assert_recovered_with(disk, expected_image, ino, |expected, recovered| {
        assert_eq!(vfs::quota_getnextquota(recovered, start),
            vfs::quota_getnextquota(expected, start));
    })
}

fn assert_recovered_with(
    disk: &Arc<dyn BlockDevice>, expected_image: &[u8], ino: u32,
    compare_quota: impl FnOnce(&SuperBlock, &SuperBlock),
) -> Recovered {
    // Snapshot while the failed mount still exists: shutdown must not be the
    // mechanism that repairs or hides the incomplete transaction.
    let physical = snapshot(disk);
    let (expected, expected_sb) = mount_result(common::project_quota::disk_from(expected_image.to_vec())).unwrap();
    let recovered_disk = common::project_quota::disk_from(physical);
    let (recovered, recovered_sb) = mount_result(recovered_disk.clone()).unwrap();
    let raw = recovered.state().mount.read_inode(ino).expect("recovered inode");
    let expected_raw = expected.state().mount.read_inode(ino).expect("expected inode");
    assert_eq!(raw.i_blocks, expected_raw.i_blocks);
    assert_eq!(raw.size, expected_raw.size);
    assert_eq!(raw.i_block, expected_raw.i_block);
    assert_eq!(recovered.state().mount.state_free_blocks(), expected.state().mount.state_free_blocks());
    compare_quota(&expected_sb, &recovered_sb);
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
    Recovered { fs: recovered, sb: recovered_sb, disk: recovered_disk }
}

pub(crate) fn check_media(bytes: &[u8], ino: u32) {
    common::project_quota::check_image(bytes, &format!("inode-{ino}"));
}
