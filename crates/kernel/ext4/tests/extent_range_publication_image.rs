//! Range mutation retains unaffected extent paths and publishes free ownership together.
extern crate alloc;
mod common;
use std::sync::{Arc, Mutex};
use block::{BlockDevice, BlockOp, BlockRequest};

struct ReadGate { sector: u64, armed: std::sync::atomic::AtomicBool, entered: std::sync::Barrier, release: std::sync::Barrier }
struct ReadSpy { inner: Arc<common::crash::CrashDisk>, reads: Mutex<Vec<(u64, u32)>>, gate: Mutex<Option<Arc<ReadGate>>> }
impl BlockDevice for ReadSpy {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::types::KResult<()> {
        if request.op == BlockOp::Read {
            self.reads.lock().unwrap().push((request.start_block, request.len_blocks));
            let gate = self.gate.lock().unwrap().clone();
            if let Some(gate) = gate.filter(|gate| request.start_block <= gate.sector
                && gate.sector < request.start_block + u64::from(request.len_blocks)) {
                if gate.armed.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    gate.entered.wait();
                    gate.release.wait();
                }
            }
        }
        self.inner.submit_sync(request)
    }
    fn flush(&self) -> block::types::KResult<()> { self.inner.flush() }
}

fn sparse(count: u32) -> (Arc<ReadSpy>, ext4::Mount, u32) {
    common::boot_hosted_pmm();
    let disk = Arc::new(ReadSpy { inner: common::crash::CrashDisk::new(include_bytes!("mini-j.img"), 512), reads: Mutex::new(Vec::new()), gate: Mutex::new(None) });
    let m = ext4::Mount::open(disk.clone()).unwrap();
    m.begin_batch();
    let ino = m.create_file(2, b"ranges", 0o600, 0, 0).unwrap();
    let bs = u64::from(m.sb.block_size);
    for index in 0..count { m.write_at(ino, 2 * u64::from(index) * bs, &[index as u8 + 1]).unwrap(); }
    m.commit_batch().unwrap();
    (disk, m, ino)
}

fn leftmost_leaf(m: &ext4::Mount, ino: u32) -> u64 {
    let raw = m.read_inode(ino).unwrap();
    let h = ext4::parse_extent_header(&raw.i_block).unwrap();
    assert!(h.depth > 0);
    let mut block = ext4::inode::parse_extent_idx(&raw.i_block, &h, 0).unwrap().leaf_lba();
    for _ in 1..h.depth {
        let bytes = m.read_meta_byte_range(block * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
        let h = ext4::inode::parse_extent_header_slice(&bytes).unwrap();
        block = ext4::inode::parse_extent_idx_slice(&bytes, &h, 0).unwrap().leaf_lba();
    }
    block
}

fn assert_not_read(disk: &ReadSpy, m: &ext4::Mount, block: u64) {
    let sector = block * u64::from(m.sb.sectors_per_block());
    assert!(!disk.reads.lock().unwrap().iter().any(|&(start, count)| start <= sector && sector < start + u64::from(count)),
        "untouched prefix leaf was read during a suffix mutation");
}

#[test]
fn later_free_failure_preserves_punch_and_collapse_mapping_size_and_counters() {
    for collapse in [false, true] {
        let (_disk, m, ino) = sparse(16);
        let before = m.read_inode_bytes(ino).unwrap().0;
        let mapping = m.extent_map(ino).unwrap();
        let free = m.state_free_blocks();
        let bs = u64::from(m.sb.block_size);
        m.fail_free_block_after_for_tests(1);
        let result = if collapse { m.collapse_range_inode(ino, 2 * bs, 6 * bs) }
            else { m.punch_hole_inode(ino, 2 * bs, 6 * bs) };
        assert_eq!(result, Err(ext4::MountError::BlockIo));
        assert_eq!(m.read_inode_bytes(ino).unwrap().0, before);
        assert_eq!(m.extent_map(ino).unwrap(), mapping);
        assert_eq!(m.state_free_blocks(), free);
        let raw = m.read_inode(ino).unwrap();
        for index in 0..16 { assert_eq!(m.read_file_block(&raw, 2 * index).unwrap()[0], index as u8 + 1); }
    }
}

#[test]
fn small_punch_neither_reads_nor_replaces_unaffected_prefix_leaf() {
    let (disk, m, ino) = sparse(150);
    let leaf = leftmost_leaf(&m, ino);
    let before = m.read_meta_byte_range(leaf * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    let free = m.state_free_blocks();
    m.drop_metadata_cache_for_tests();
    disk.reads.lock().unwrap().clear();
    let bs = u64::from(m.sb.block_size);
    m.punch_hole_inode(ino, 298 * bs, bs).unwrap();
    assert_not_read(&disk, &m, leaf);
    assert_eq!(leftmost_leaf(&m, ino), leaf);
    assert_eq!(m.read_meta_byte_range(leaf * bs, m.sb.block_size as usize).unwrap(), before);
    assert_eq!(m.state_free_blocks(), free + 1);
    m.commit_batch().unwrap();
    drop(m);
    let reader = ext4::Mount::open(disk).unwrap();
    let raw = reader.read_inode(ino).unwrap();
    assert_eq!(reader.read_file_block(&raw, 296).unwrap()[0], 149);
    assert!(reader.extent_map(ino).unwrap().iter().all(|&(logical, _, _, _)| logical != 298));
}

#[test]
fn suffix_shift_keeps_prefix_leaf_and_publishes_eof_with_mapping() {
    let (disk, m, ino) = sparse(150);
    let leaf = leftmost_leaf(&m, ino);
    let before = m.read_meta_byte_range(leaf * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    let old = m.read_inode(ino).unwrap();
    let h = ext4::parse_extent_header(&old.i_block).unwrap();
    assert!(h.entries > 1);
    let boundary = ext4::inode::parse_extent_idx(&old.i_block, &h, 1).unwrap().block;
    let bs = u64::from(m.sb.block_size);
    m.drop_metadata_cache_for_tests();
    disk.reads.lock().unwrap().clear();
    m.insert_range_inode(ino, u64::from(boundary) * bs, 2 * bs).unwrap();
    assert_not_read(&disk, &m, leaf);
    assert_eq!(leftmost_leaf(&m, ino), leaf);
    assert_eq!(m.read_meta_byte_range(leaf * bs, m.sb.block_size as usize).unwrap(), before);
    let shifted = m.read_inode(ino).unwrap();
    assert_eq!(shifted.size, old.size + 2 * bs);
    assert_eq!(m.read_file_block(&shifted, boundary + 2).unwrap()[0], (boundary / 2) as u8 + 1);
    m.collapse_range_inode(ino, u64::from(boundary) * bs, 2 * bs).unwrap();
    assert_eq!(m.read_inode(ino).unwrap().size, old.size);
    assert_eq!(m.read_file_block(&m.read_inode(ino).unwrap(), boundary).unwrap()[0], (boundary / 2) as u8 + 1);
}

#[test]
fn failed_initial_insert_eof_publication_keeps_every_mapping() {
    let (_disk, mount, ino) = sparse(150);
    let before = mount.read_inode_bytes(ino).unwrap().0;
    let mapping = mount.extent_map(ino).unwrap();
    let free = mount.state_free_blocks();
    mount.fail_inode_write_for_tests(ino, 0);
    assert_eq!(mount.insert_range_inode(ino, 0, u64::from(mount.sb.block_size)), Err(ext4::MountError::BlockIo));
    assert_eq!(mount.read_inode_bytes(ino).unwrap().0, before);
    assert_eq!(mount.extent_map(ino).unwrap(), mapping);
    assert_eq!(mount.state_free_blocks(), free);
}

#[test]
fn failed_second_insert_leaf_keeps_enlarged_eof_and_exact_moved_suffix() {
    let (disk, mount, ino) = sparse(150);
    let raw = mount.read_inode(ino).unwrap();
    let h = ext4::parse_extent_header(&raw.i_block).unwrap();
    assert_eq!(h.depth, 1);
    assert!(h.entries > 1);
    let cutoff = ext4::inode::parse_extent_idx(&raw.i_block, &h, h.entries - 1).unwrap().block;
    let expected: Vec<_> = mount.extent_map(ino).unwrap().into_iter().map(|(key, physical, blocks, unwritten)|
        (if key >= cutoff { key + 1 } else { key }, physical, blocks, unwritten)).collect();
    let free = mount.state_free_blocks();
    let bs = u64::from(mount.sb.block_size);
    mount.fail_extent_block_write_after_for_tests(1);
    assert_eq!(mount.insert_range_inode(ino, 0, bs), Err(ext4::MountError::BlockIo));
    mount.commit_batch().unwrap();
    drop(mount);
    let reader = ext4::Mount::open(disk.clone()).unwrap();
    assert_eq!(reader.read_inode(ino).unwrap().size, raw.size + bs);
    assert_eq!(reader.extent_map(ino).unwrap(), expected);
    assert_eq!(reader.state_free_blocks(), free);
    drop(reader);
    assert_ne!(common::fsck::e2fsck_clean(&disk.inner.snapshot()), Some(false));
}

#[test]
fn middle_punch_splits_only_the_full_leaf_and_releases_unpublished_new_nodes_on_error() {
    let (_disk, m, ino) = sparse(0);
    let bs = u64::from(m.sb.block_size);
    m.write_at(ino, 0, &vec![0x51; 3 * m.sb.block_size as usize]).unwrap();
    for logical in [10, 12, 14, 16, 18] { m.write_at(ino, logical * bs, &[0x73]).unwrap(); }
    assert_eq!(m.extent_map(ino).unwrap()[0].2, 3, "fixture has a splittable three-block extent");
    let leaf = leftmost_leaf(&m, ino);
    let mut bytes = m.read_meta_byte_range(leaf * bs, m.sb.block_size as usize).unwrap();
    let entries = u16::from_le_bytes(bytes[2..4].try_into().unwrap());
    bytes[4..6].copy_from_slice(&entries.to_le_bytes());
    ext4::csum::stamp_extent_block_csum(&m.sb, ino, m.read_inode(ino).unwrap().generation, &mut bytes);
    m.run_journaled(ext4::JournalCredits::new(1, 0), |m| m.metadata_write(leaf * bs, &bytes)).unwrap();
    let before = m.read_inode_bytes(ino).unwrap().0;
    let mapping = m.extent_map(ino).unwrap();
    let free = m.state_free_blocks();
    m.fail_inode_write_for_tests(ino, 0);
    assert_eq!(m.punch_hole_inode(ino, bs, bs), Err(ext4::MountError::BlockIo));
    assert_eq!(m.read_inode_bytes(ino).unwrap().0, before);
    assert_eq!(m.extent_map(ino).unwrap(), mapping);
    assert_eq!(m.state_free_blocks(), free);
    m.punch_hole_inode(ino, bs, bs).unwrap();
    let raw = m.read_inode(ino).unwrap();
    assert_eq!(m.read_file_block(&raw, 0).unwrap()[0], 0x51);
    assert_eq!(m.read_file_block(&raw, 2).unwrap()[0], 0x51);
    assert_eq!(m.state_free_blocks(), free, "one new tree node replaces the returned data block");
    assert!(m.extent_map(ino).unwrap().iter().all(|&(logical, _, _, _)| logical != 1));
}

#[test]
fn range_publication_preserves_a_timestamp_written_after_mapping_preparation() {
    let (disk, m, ino) = sparse(8);
    let bitmap = m.group_desc(0).unwrap().block_bitmap;
    let gate = Arc::new(ReadGate {
        sector: bitmap * u64::from(m.sb.sectors_per_block()), armed: std::sync::atomic::AtomicBool::new(true),
        entered: std::sync::Barrier::new(2), release: std::sync::Barrier::new(2),
    });
    *disk.gate.lock().unwrap() = Some(gate.clone());
    m.drop_metadata_cache_for_tests();
    let now = vfs::Timespec64::from_clock_ns(1_800_000_000_123_456_789);
    let bs = u64::from(m.sb.block_size);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| m.punch_hole_inode(ino, 2 * bs, bs));
        gate.entered.wait();
        m.touch_inode_ctime(ino, now).unwrap();
        gate.release.wait();
        worker.join().unwrap().unwrap();
    });
    assert_eq!(m.read_inode(ino).unwrap().ctime, now,
        "mapping publication must merge its fields into the current inode slot");
}

#[test]
fn punch_reaching_partial_eof_frees_the_last_block_without_changing_size() {
    for legacy in [false, true] {
        let (_disk, m, ino) = sparse(0);
        if legacy {
            let (mut raw, _) = m.read_inode_bytes(ino).unwrap();
            let flags = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap()) & !ext4::inode::EXT4_EXTENTS_FL;
            raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
            raw[0x28..0x28 + ext4::inode::I_BLOCK_LEN].fill(0);
            m.write_inode_bytes(ino, &raw).unwrap();
        }
        m.write_at(ino, 0, &[0x55]).unwrap();
        let free = m.state_free_blocks();
        m.punch_hole_inode(ino, 0, 1).unwrap();
        assert_eq!(m.read_inode(ino).unwrap().size, 1);
        assert!(m.extent_map(ino).unwrap().is_empty());
        assert_eq!(m.state_free_blocks(), free + 1);
    }
}

#[test]
fn multi_leaf_shift_round_trip_preserves_every_mapping_and_durable_eof() {
    let (disk, mount, ino) = sparse(150);
    let bs = u64::from(mount.sb.block_size);
    let original = mount.extent_map(ino).unwrap();
    let size = mount.read_inode(ino).unwrap().size;
    let moved = original.iter().filter(|e| e.0 >= 4).count();
    assert!(moved > 100);
    mount.insert_range_inode(ino, 4 * bs, 5 * bs).unwrap();
    let after = mount.extent_map(ino).unwrap();
    let expected: Vec<_> = original.iter().map(|&(key, p, n, u)| (if key >= 4 { key + 5 } else { key }, p, n, u)).collect();
    assert_eq!(after, expected);
    mount.collapse_range_inode(ino, 4 * bs, 5 * bs).unwrap();
    mount.commit_batch().unwrap();
    drop(mount);
    let reader = ext4::Mount::open(disk).unwrap();
    assert_eq!(reader.read_inode(ino).unwrap().size, size);
    assert_eq!(reader.extent_map(ino).unwrap(), original);
}

#[test]
fn interrupted_multi_leaf_truncate_recovers_the_durable_eof() {
    let (disk, mount, ino) = sparse(150);
    let bs = u64::from(mount.sb.block_size);
    let old = mount.read_inode(ino).unwrap();
    let header = ext4::parse_extent_header(&old.i_block).unwrap();
    assert_eq!(header.depth, 1);
    let cutoff = ext4::inode::parse_extent_idx(&old.i_block, &header, header.entries - 1).unwrap().block;
    let mapping = mount.extent_map(ino).unwrap();
    let last_leaf_blocks: u32 = mapping.iter().filter(|e| e.0 >= cutoff).map(|e| e.2).sum();
    // Retire all blocks and the external leaf in the first window. Fail the
    // next window before its mapping or allocation-bitmap update publishes.
    mount.fail_free_block_after_for_tests(last_leaf_blocks + 1);
    assert_eq!(mount.truncate_inode(ino, bs), Err(ext4::MountError::BlockIo));
    assert_eq!(mount.read_sb_last_orphan().unwrap(), ino);
    assert_eq!(mount.read_inode(ino).unwrap().size, bs);
    assert_eq!(mount.extent_map(ino).unwrap(), mapping.iter().copied().filter(|e| e.0 < cutoff).collect::<Vec<_>>());
    mount.commit_batch().unwrap();
    drop(mount);
    let reader = ext4::Mount::open(disk.clone()).unwrap();
    assert_eq!(reader.extent_map(ino).unwrap(), vec![mapping[0]]);
    assert_eq!(reader.read_inode(ino).unwrap().size, bs);
    assert_eq!(reader.read_sb_last_orphan().unwrap(), 0);
    drop(reader);
    assert_ne!(common::fsck::e2fsck_clean(&disk.inner.snapshot()), Some(false));
}
