//! Failed qtree insertion owns every allocated prefix before offset handoff.
extern crate alloc;
mod common;
use std::{collections::BTreeSet, sync::Arc};
use vfs::fs::FileSystem;

const NEW_ID: u32 = 0x8123_4567;
const QSIZE: usize = 1024;
const RECORD: usize = 72;

fn le32(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }
fn le16(bytes: &[u8], at: usize) -> u16 { u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) }

fn mounted(disk: Arc<dyn block::BlockDevice>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<vfs::SuperBlock>) {
    let mount = ext4::rootfs::Ext4Mount::open(disk).unwrap();
    let backend: Arc<dyn FileSystem> = mount.clone();
    let sb = common::realize_sb_result(backend.clone(), backend.root(), 0x1121, "ext4".into()).unwrap();
    (mount, sb)
}

fn quota_bytes(mount: &ext4::Mount) -> (ext4::Inode, Vec<u8>) {
    let raw = mount.read_inode(mount.sb.prj_quota_inum).unwrap();
    let bs = mount.sb.block_size as usize;
    let mut bytes = Vec::new();
    for logical in 0..raw.size.div_ceil(bs as u64) {
        bytes.extend(mount.read_file_block_meta(&raw, logical as u32).unwrap());
    }
    bytes.truncate(raw.size as usize);
    (raw, bytes)
}

struct Audit { blocks: u32, free: BTreeSet<u32>, ids: BTreeSet<u32> }

fn walk(bytes: &[u8], count: u32, block: u32, depth: u32, key: u32,
    tree: &mut BTreeSet<u32>, records: &mut BTreeSet<u32>, ids: &mut BTreeSet<u32>) {
    assert!((1..count).contains(&block));
    assert!(tree.insert(block), "qtree cycle or shared index block");
    let node = &bytes[block as usize * QSIZE..][..QSIZE];
    for index in 0..256 {
        let next = le32(node, index * 4);
        if next == 0 { continue; }
        assert!((2..count).contains(&next));
        let id = (key << 8) | index as u32;
        if depth == 3 {
            records.insert(next);
            let data = &bytes[next as usize * QSIZE..][..QSIZE];
            assert!((0..(QSIZE - 16) / RECORD).any(|slot| {
                let record = &data[16 + slot * RECORD..][..RECORD];
                record.iter().any(|&byte| byte != 0) && le32(record, 0) == id
            }), "tree points to a missing record {id}");
            assert!(ids.insert(id));
        } else { walk(bytes, count, next, depth + 1, id, tree, records, ids); }
    }
}

fn audit(bytes: &[u8]) -> Audit {
    assert_eq!(le32(bytes, 4), 1, "fixture uses VFS-v1 records");
    let count = le32(bytes, 20);
    assert!(count as usize * QSIZE <= bytes.len());
    let mut tree = BTreeSet::new();
    let mut records = BTreeSet::new();
    let mut ids = BTreeSet::new();
    walk(bytes, count, 1, 0, 0, &mut tree, &mut records, &mut ids);
    let mut free = BTreeSet::new();
    let mut next = le32(bytes, 24);
    while next != 0 {
        assert!((2..count).contains(&next));
        assert!(free.insert(next), "free qblock cycle");
        assert!(!tree.contains(&next) && !records.contains(&next));
        let node = &bytes[next as usize * QSIZE..][..QSIZE];
        assert!(node[4..].iter().all(|&byte| byte == 0));
        next = le32(node, 0);
    }
    let mut entry_list = BTreeSet::new();
    let mut previous = 0;
    next = le32(bytes, 28);
    while next != 0 {
        assert!((2..count).contains(&next));
        assert!(entry_list.insert(next), "free-entry cycle");
        assert!(records.contains(&next));
        let node = &bytes[next as usize * QSIZE..][..QSIZE];
        assert_eq!(le32(node, 4), previous);
        previous = next;
        next = le32(node, 0);
    }
    for &record_block in &records {
        let node = &bytes[record_block as usize * QSIZE..][..QSIZE];
        let used = (0..(QSIZE - 16) / RECORD).filter(|&slot|
            node[16 + slot * RECORD..][..RECORD].iter().any(|&byte| byte != 0)).count();
        assert_eq!(usize::from(le16(node, 8)), used, "record count must match actual records");
        assert_eq!(entry_list.contains(&record_block), used < (QSIZE - 16) / RECORD);
    }
    for block in 2..count {
        assert_eq!(usize::from(tree.contains(&block)) + usize::from(records.contains(&block))
            + usize::from(free.contains(&block)), 1, "qblock {block} has no unique owner");
    }
    Audit { blocks: count, free, ids }
}

fn check_media(bytes: &[u8], label: &str) {
    let path = std::env::temp_dir().join(format!("oxide-quota-prefix-{}-{label}.img", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    let result = std::process::Command::new("e2fsck").args(["-f", "-n"]).arg(&path).output();
    std::fs::remove_file(&path).unwrap();
    let result = result.unwrap();
    assert!(result.status.success(), "{}{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn every_new_branch_prefix_cut_retains_reusable_capacity_and_retry() {
    common::boot_hosted_pmm();
    // Three new index qblocks, one existing data-block reservation, then the
    // four parent links: each logical write must fail once, not be retried.
    for cut in 0..8 {
        let disk = common::crash::CrashDisk::new(&common::project_quota::image(), 512);
        let (fs, sb) = mounted(disk.clone());
        sb.sync_fs(true).unwrap();
        let (before_inode, before) = quota_bytes(&fs.state().mount);
        let before = audit(&before);
        let free = fs.state().mount.state_free_blocks();
        let usage = vfs::quota_getquota(&sb, vfs::Kqid::project(0)).unwrap();
        fs.state().mount.fail_quota_qblk_write_after_for_tests(cut);
        assert_eq!(vfs::quota_getquota(&sb, vfs::Kqid::project(NEW_ID)), Err(vfs::VfsError::Eio), "cut {cut}");
        let (after_inode, after) = quota_bytes(&fs.state().mount);
        let after = audit(&after);
        assert_eq!(after.ids, before.ids);
        assert!(!after.ids.contains(&NEW_ID));
        assert_eq!(after.blocks - before.blocks, (after.free.len() - before.free.len()) as u32);
        let allocated = (after_inode.i_blocks - before_inode.i_blocks) / u64::from(fs.state().mount.sb.sectors_per_block());
        assert_eq!(free - fs.state().mount.state_free_blocks(), allocated);
        assert_eq!(vfs::quota_getquota(&sb, vfs::Kqid::project(0)).unwrap().dqb_curspace, usage.dqb_curspace);
        sb.sync_fs(true).unwrap();
        let snapshot = disk.snapshot();
        check_media(&snapshot, &format!("cut-{cut}"));
        let reopened_disk = common::crash::CrashDisk::new(&snapshot, 512);
        let (reopened, reopened_sb) = mounted(reopened_disk.clone());
        let (_, bytes) = quota_bytes(&reopened.state().mount);
        assert_eq!(audit(&bytes).ids, before.ids);
        let mut limits = vfs::MemDqblk::new();
        limits.dqb_bhardlimit = 1 << 20;
        vfs::quota_setquota(&reopened_sb, vfs::Kqid::project(NEW_ID), limits).unwrap();
        reopened_sb.sync_fs(true).unwrap();
        let (_, bytes) = quota_bytes(&reopened.state().mount);
        let retried = audit(&bytes);
        assert!(retried.ids.contains(&NEW_ID));
        if after.free.len() - before.free.len() == 3 { assert_eq!(retried.blocks, after.blocks); }
        check_media(&reopened_disk.snapshot(), &format!("retry-{cut}"));
    }
}

#[test]
fn existing_record_reservation_failure_preserves_entry_count_and_free_head() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(&common::project_quota::image(), 512);
    let (fs, sb) = mounted(disk.clone());
    sb.sync_fs(true).unwrap();
    let (_, before) = quota_bytes(&fs.state().mount);
    audit(&before);
    fs.state().mount.fail_next_quota_qblk_write_for_tests();
    assert_eq!(vfs::quota_getquota(&sb, vfs::Kqid::project(1)), Err(vfs::VfsError::Eio));
    let (_, after) = quota_bytes(&fs.state().mount);
    assert_eq!(after, before);
    vfs::quota_getquota(&sb, vfs::Kqid::project(1)).unwrap();
    sb.sync_fs(true).unwrap();
    let (_, after) = quota_bytes(&fs.state().mount);
    assert!(audit(&after).ids.contains(&1));
    check_media(&disk.snapshot(), "existing-record-retry");
}

#[test]
fn full_record_free_entry_transition_is_prepared_with_its_parent_link() {
    common::boot_hosted_pmm();
    for cut in 0..2 {
        let disk = common::crash::CrashDisk::new(&common::project_quota::image(), 512);
        let (fs, sb) = mounted(disk.clone());
        // The formatted fixture has one project-0 record. Fill all but the
        // final slot, so inserting 13 removes this block from free_entry.
        for id in 1..13 { vfs::quota_getquota(&sb, vfs::Kqid::project(id)).unwrap(); }
        sb.sync_fs(true).unwrap();
        let (_, before) = quota_bytes(&fs.state().mount);
        let state = audit(&before);
        let head = le32(&before, 28);
        assert_ne!(head, 0);
        assert_eq!(le16(&before, head as usize * QSIZE + 8), 13,
            "the free-entry removal branch must actually be reached");
        fs.state().mount.fail_quota_qblk_write_after_for_tests(cut);
        assert_eq!(vfs::quota_getquota(&sb, vfs::Kqid::project(13)), Err(vfs::VfsError::Eio));
        let (_, after) = quota_bytes(&fs.state().mount);
        assert_eq!(after, before);
        assert_eq!(audit(&after).ids, state.ids);
        vfs::quota_getquota(&sb, vfs::Kqid::project(13)).unwrap();
        sb.sync_fs(true).unwrap();
        let (_, after) = quota_bytes(&fs.state().mount);
        let completed = audit(&after);
        assert!(completed.ids.contains(&13));
        assert_eq!(le32(&after, 28), 0);
        assert_eq!(le16(&after, head as usize * QSIZE + 8), 14);
        let snapshot = disk.snapshot();
        check_media(&snapshot, &format!("full-record-{cut}"));
        let (reopened, _) = mounted(common::crash::CrashDisk::new(&snapshot, 512));
        let (_, persisted) = quota_bytes(&reopened.state().mount);
        assert_eq!(audit(&persisted).ids, completed.ids);
    }
}

#[test]
fn nonzero_next_free_entry_neighbor_is_atomic_with_full_head_removal() {
    common::boot_hosted_pmm();
    // A valid new-record allocation always chooses the free-entry list head.
    // Its next neighbor is reachable; a previous neighbor is not fabricated.
    for bs in [1024, 4096] {
    for cut in 0..3 {
        let disk = common::crash::CrashDisk::new(&common::project_quota::image_with(bs, false), 512);
        let (fs, sb) = mounted(disk.clone());
        for id in 1..28 { vfs::quota_getquota(&sb, vfs::Kqid::project(id)).unwrap(); }
        let (_, full) = quota_bytes(&fs.state().mount);
        audit(&full);
        assert_eq!(le32(&full, 28), 0, "two record blocks must both be full");
        for id in [1, 14] {
            let dq = sb.s_dquot.dqget(vfs::Kqid::project(id)).unwrap();
            // dqget owns one logical reference. Keep only its allocation alive
            // while retiring that reference and the inactive fake record.
            sb.s_dquot.dqput(dq.clone());
            sb.s_dquot.drop_inactive_dquot(dq).unwrap();
        }
        sb.sync_fs(true).unwrap();
        let (_, before) = quota_bytes(&fs.state().mount);
        let state = audit(&before);
        assert_eq!(state.ids.len(), 26);
        let head = le32(&before, 28);
        assert_ne!(head, 0);
        let next = le32(&before, head as usize * QSIZE);
        assert_ne!(next, 0, "next-neighbor preparation must actually be reached");
        assert_eq!(le32(&before, next as usize * QSIZE + 4), head);
        assert_eq!(le16(&before, head as usize * QSIZE + 8), 13);
        assert_eq!(le16(&before, next as usize * QSIZE + 8), 13);
        fs.state().mount.fail_quota_qblk_write_after_for_tests(cut);
        assert_eq!(vfs::quota_getquota(&sb, vfs::Kqid::project(28)), Err(vfs::VfsError::Eio), "neighbor cut {cut}");
        let (_, after) = quota_bytes(&fs.state().mount);
        assert_eq!(after, before, "cut {cut} must not publish a partial neighbor unlink");
        assert_eq!(audit(&after).ids, state.ids);
        vfs::quota_getquota(&sb, vfs::Kqid::project(28)).unwrap();
        sb.sync_fs(true).unwrap();
        let (_, after) = quota_bytes(&fs.state().mount);
        let finished = audit(&after);
        assert!(finished.ids.contains(&28));
        assert_eq!(le32(&after, 28), next);
        assert_eq!(le32(&after, next as usize * QSIZE + 4), 0);
        assert_eq!(le16(&after, head as usize * QSIZE + 8), 14);
        let snapshot = disk.snapshot();
        check_media(&snapshot, &format!("next-neighbor-{bs}-{cut}"));
        let (reopened, _) = mounted(common::crash::CrashDisk::new(&snapshot, 512));
        let (_, persisted) = quota_bytes(&reopened.state().mount);
        assert_eq!(audit(&persisted).ids, finished.ids);
    }
    }
}

#[test]
fn failed_prefix_cleanup_aborts_admission_without_publishing_partial_tree() {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(&common::project_quota::image(), 512);
    let (fs, sb) = mounted(disk.clone());
    sb.sync_fs(true).unwrap();
    let mount = &fs.state().mount;
    let (_, before) = quota_bytes(mount);
    let ids = audit(&before).ids;
    mount.fail_quota_qblk_write_after_for_tests(1);
    mount.fail_next_quota_info_write_for_tests();
    assert_eq!(vfs::quota_getquota(&sb, vfs::Kqid::project(NEW_ID)), Err(vfs::VfsError::Eio));
    assert_eq!(mount.create_file(2, b"after-cleanup-abort", 0o600, 0, 0),
        Err(ext4::MountError::JournalAborted), "failed cleanup closes subsequent mutation admission");
    let snapshot = disk.snapshot();
    let (reopened, _) = mounted(common::crash::CrashDisk::new(&snapshot, 512));
    let (_, bytes) = quota_bytes(&reopened.state().mount);
    assert_eq!(audit(&bytes).ids, ids, "no partial qtree became durable");
    check_media(&snapshot, "cleanup-abort");
}
