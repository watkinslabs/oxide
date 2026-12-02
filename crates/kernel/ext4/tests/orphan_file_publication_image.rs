//! Orphan-file insertion failure and full-file fallback publication.
extern crate alloc;
mod common;

#[test]
fn a_full_orphan_file_falls_back_to_the_legacy_chain() {
    let m = ext4::Mount::open(common::orphan_file::build()).unwrap();
    let file = m.read_inode(m.sb.orphan_file_inum).unwrap();
    let slots = file.size / u64::from(m.sb.block_size) * u64::from((m.sb.block_size - 8) / 4);
    for _ in 0..slots { m.create_anonymous(2, 0o600).unwrap(); }
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0, "the final slot must precede fallback");
    let fallback = m.create_anonymous(2, 0o600).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), fallback);
}

#[test]
fn repeated_orphan_file_add_and_delete_keep_one_stable_record() {
    let disk = common::orphan_file::build();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let ino = m.create_file(2, b"candidate", 0o600, 0, 0).unwrap();
    assert_eq!(common::orphan_file::record(&m, &*disk, ino), None);
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
    m.orphan_add(ino).unwrap();
    let record = common::orphan_file::record(&m, &*disk, ino).unwrap();
    m.orphan_add(ino).unwrap();
    assert_eq!(common::orphan_file::record(&m, &*disk, ino), Some(record));
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
    m.orphan_del(ino).unwrap();
    m.orphan_del(ino).unwrap();
    assert_eq!(common::orphan_file::record(&m, &*disk, ino), None);
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
}

#[test]
fn a_failed_orphan_file_add_publishes_neither_slot_nor_fallback_chain() {
    let disk = common::orphan_file::build();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let ino = m.create_file(2, b"candidate", 0o600, 0, 0).unwrap();
    m.fail_next_metadata_write_for_tests();
    assert_eq!(m.orphan_add(ino), Err(ext4::MountError::BlockIo));
    assert_eq!(common::orphan_file::record(&m, &*disk, ino), None);
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
    m.orphan_add(ino).unwrap();
    assert!(common::orphan_file::record(&m, &*disk, ino).is_some());
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
}

#[test]
fn a_failed_orphan_file_delete_retains_the_slot_until_retry() {
    let disk = common::orphan_file::build();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let ino = m.create_file(2, b"candidate", 0o600, 0, 0).unwrap();
    m.orphan_add(ino).unwrap();
    let record = common::orphan_file::record(&m, &*disk, ino).unwrap();
    m.fail_next_metadata_write_for_tests();
    assert_eq!(m.orphan_del(ino), Err(ext4::MountError::BlockIo));
    assert_eq!(common::orphan_file::record(&m, &*disk, ino), Some(record));
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
    m.orphan_del(ino).unwrap();
    assert_eq!(common::orphan_file::record(&m, &*disk, ino), None);
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
}
