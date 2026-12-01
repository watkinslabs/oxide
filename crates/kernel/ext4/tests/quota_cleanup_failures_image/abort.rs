use super::*;
#[path = "recovery.rs"]
pub(super) mod recovery;

pub(super) use recovery::{check_media, snapshot};

// This is an uncommitted journalled operation contract. Failed cleanup poisons
// live allocation state; only an independent recovery can establish disk safety.
pub(super) fn assert_aborted_durable_baseline(
    disk: &Arc<dyn BlockDevice>, baseline: &[u8], m: &ext4::rootfs::Ext4Mount,
    sb: &SuperBlock, qid: Kqid, ino: u32, before_free: u64,
    before_raw: &ext4::Inode, before_q: u64,
) -> recovery::Recovered {
    assert_eq!(m.state().mount.free_block_failure_count_for_tests(), 1,
        "the injected cleanup free failure must actually fire");
    assert!(matches!(m.state().mount.write_at(ino, 0, &[0xEE]),
        Err(ext4::MountError::JournalAborted | ext4::MountError::ReadOnly)),
        "unanchored cleanup failure must close mutation admission");
    assert!(sb.sync_fs(true).is_err(), "aborted transaction must not sync successfully");
    recovery::assert_recovered_durable_baseline(disk, baseline, qid, ino, before_free, before_raw, before_q)
}
