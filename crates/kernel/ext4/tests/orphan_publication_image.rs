//! Legacy orphan chain publication is atomic across inode and superblock slots.
extern crate alloc;
mod common;

fn mount() -> ext4::Mount {
    let disk = common::crash::CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let m = ext4::Mount::open(disk).unwrap();
    m.begin_batch();
    m
}

fn next(m: &ext4::Mount, ino: u32) -> u32 {
    let (bytes, _) = m.read_inode_bytes(ino).unwrap();
    u32::from_le_bytes(bytes[0x14..0x18].try_into().unwrap())
}

#[test]
fn failed_second_orphan_add_preparation_preserves_both_links() {
    common::boot_hosted_pmm();
    let m = mount();
    let old = m.create_anonymous(2, 0o600).unwrap();
    let new = m.create_file(2, b"new", 0o600, 0, 0).unwrap();
    m.fail_metadata_write_after_for_tests(1);
    assert_eq!(m.orphan_add(new), Err(ext4::MountError::BlockIo));
    assert_eq!(m.read_sb_last_orphan().unwrap(), old);
    assert_eq!(next(&m, old), 0);
    assert_eq!(next(&m, new), 0);
    m.orphan_add(new).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), new);
    assert_eq!(next(&m, new), old);
}

#[test]
fn failed_second_orphan_head_delete_preparation_preserves_both_links() {
    common::boot_hosted_pmm();
    let m = mount();
    let tail = m.create_anonymous(2, 0o600).unwrap();
    let head = m.create_anonymous(2, 0o600).unwrap();
    m.fail_metadata_write_after_for_tests(1);
    assert_eq!(m.orphan_del(head), Err(ext4::MountError::BlockIo));
    assert_eq!(m.read_sb_last_orphan().unwrap(), head);
    assert_eq!(next(&m, head), tail);
    m.orphan_del(head).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), tail);
    assert_eq!(next(&m, head), 0);
}

#[test]
fn same_inode_table_block_delete_composes_both_slots() {
    common::boot_hosted_pmm();
    let m = mount();
    let tail = m.create_anonymous(2, 0o600).unwrap();
    let middle = m.create_anonymous(2, 0o600).unwrap();
    let head = m.create_anonymous(2, 0o600).unwrap();
    let (_, middle_off) = m.read_inode_bytes(middle).unwrap();
    let (_, head_off) = m.read_inode_bytes(head).unwrap();
    assert_eq!(middle_off / u64::from(m.sb.block_size), head_off / u64::from(m.sb.block_size));
    m.fail_metadata_write_after_for_tests(1);
    assert_eq!(m.orphan_del(middle), Err(ext4::MountError::BlockIo));
    assert_eq!(m.read_sb_last_orphan().unwrap(), head);
    assert_eq!(next(&m, head), middle);
    assert_eq!(next(&m, middle), tail);
    m.orphan_del(middle).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), head);
    assert_eq!(next(&m, head), tail);
    assert_eq!(next(&m, middle), 0);
}

#[test]
fn inode_write_failure_remains_at_orphan_preparation_boundary() {
    common::boot_hosted_pmm();
    let m = mount();
    let tail = m.create_anonymous(2, 0o600).unwrap();
    let head = m.create_anonymous(2, 0o600).unwrap();
    m.fail_next_inode_write_for_tests();
    assert_eq!(m.orphan_del(head), Err(ext4::MountError::BlockIo));
    assert_eq!(m.read_sb_last_orphan().unwrap(), head);
    assert_eq!(next(&m, head), tail);
    m.orphan_del(head).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), tail);
}

#[test]
fn corrupt_existing_chain_vetoes_new_orphan_without_partial_publication() {
    common::boot_hosted_pmm();
    let m = mount();
    let old = m.create_anonymous(2, 0o600).unwrap();
    let new = m.create_file(2, b"new", 0o600, 0, 0).unwrap();
    let (mut raw, _) = m.read_inode_bytes(old).unwrap();
    raw[0x14..0x18].copy_from_slice(&(m.sb.inodes_count + 1).to_le_bytes());
    ext4::csum::stamp_inode_csum(&m.sb, old, &mut raw);
    m.write_inode_bytes(old, &raw).unwrap();
    assert_eq!(m.orphan_add(new), Err(ext4::MountError::BadBlock));
    assert_eq!(m.read_sb_last_orphan().unwrap(), old);
    assert_eq!(next(&m, new), 0);
}

fn allocated(m: &ext4::Mount, ino: u32) -> bool {
    let group = (ino - 1) / m.sb.inodes_per_group;
    let index = (ino - 1) % m.sb.inodes_per_group;
    let descriptor = m.group_desc(group).unwrap();
    let bytes = m.read_meta_byte_range(descriptor.inode_bitmap * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    bytes[index as usize / 8] & (1 << (index % 8)) != 0
}

#[test]
fn failed_final_orphan_head_preparation_keeps_inode_allocated_and_recorded() {
    common::boot_hosted_pmm();
    let m = mount();
    let ino = m.create_anonymous(2, 0o600).unwrap();
    let free = m.state_free_inodes();
    m.fail_metadata_write_after_for_tests(4);
    assert_eq!(m.free_orphan_inode(ino), Err(ext4::MountError::BlockIo));
    assert_eq!(m.read_sb_last_orphan().unwrap(), ino);
    assert_eq!(next(&m, ino), 0);
    assert!(allocated(&m, ino));
    assert_eq!(m.state_free_inodes(), free);
    m.free_orphan_inode(ino).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
    assert!(!allocated(&m, ino));
    assert_eq!(m.state_free_inodes(), free + 1);
    assert!(next(&m, ino) >= m.sb.inodes_count);
}

#[test]
fn failed_final_middle_preparation_keeps_shared_inode_slots_and_record() {
    common::boot_hosted_pmm();
    let m = mount();
    let tail = m.create_anonymous(2, 0o600).unwrap();
    let middle = m.create_anonymous(2, 0o600).unwrap();
    let head = m.create_anonymous(2, 0o600).unwrap();
    let free = m.state_free_inodes();
    m.fail_metadata_write_after_for_tests(4);
    assert_eq!(m.free_orphan_inode(middle), Err(ext4::MountError::BlockIo));
    assert!(allocated(&m, middle));
    assert_eq!(m.state_free_inodes(), free);
    assert_eq!(next(&m, head), middle);
    assert_eq!(next(&m, middle), tail);
    m.free_orphan_inode(middle).unwrap();
    assert!(!allocated(&m, middle));
    assert_eq!(m.state_free_inodes(), free + 1);
    assert_eq!(next(&m, head), tail);
    assert!(next(&m, middle) >= m.sb.inodes_count);
}

#[test]
fn failed_directory_eviction_preserves_used_dirs_until_final_inode_free() {
    common::boot_hosted_pmm();
    let m = mount();
    let before = m.group_desc(0).unwrap().used_dirs_count;
    let ino = m.create_dir(2, b"directory", 0o700, 0, 0).unwrap();
    let group = (ino - 1) / m.sb.inodes_per_group;
    assert_eq!(group, 0);
    assert_eq!(m.group_desc(group).unwrap().used_dirs_count, before + 1);
    m.rmdir(2, b"directory").unwrap();
    m.fail_next_free_block_for_tests();
    assert_eq!(m.free_orphan_inode(ino), Err(ext4::MountError::BlockIo));
    assert!(allocated(&m, ino));
    assert_eq!(m.group_desc(group).unwrap().used_dirs_count, before + 1);
    m.free_orphan_inode(ino).unwrap();
    assert!(!allocated(&m, ino));
    assert_eq!(m.group_desc(group).unwrap().used_dirs_count, before);
}
