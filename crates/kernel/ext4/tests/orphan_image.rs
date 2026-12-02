//! fsimpls D11: on-disk orphan list (s_last_orphan + i_dtime NEXT_ORPHAN
//! chaining) — ext4_orphan_add / _del / _cleanup against the journalled legacy fixture.

extern crate alloc;
mod common;
use alloc::sync::Arc;
use std::sync::Mutex;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;

struct ReadSpy { inner: Arc<dyn BlockDevice>, reads: Mutex<Vec<(u64, u32)>> }

impl BlockDevice for ReadSpy {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit_sync(&self, req: &mut BlockRequest) -> block::KResult<()> {
        if req.op == BlockOp::Read { self.reads.lock().unwrap().push((req.start_block, req.len_blocks)); }
        self.inner.submit_sync(req)
    }
    fn flush(&self) -> block::KResult<()> { self.inner.flush() }
}

fn build_disk() -> Arc<dyn BlockDevice> {
    let cap = (IMAGE.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: IMAGE.to_vec(), ..Default::default() };
    disk.submit_sync(&mut req).unwrap();
    disk
}

fn build_orphan_file_disk() -> Arc<dyn BlockDevice> {
    let mut path = std::env::temp_dir();
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    path.push(std::format!("oxide-orphan-file-{}-{id}.img", std::process::id()));
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(32 * 1024 * 1024).unwrap();
    let status = std::process::Command::new("mkfs.ext4")
        .args(["-F", "-q", "-b", "1024", "-O", "orphan_file"])
        .arg(&path).status().unwrap();
    assert!(status.success(), "mkfs.ext4 orphan_file failed");
    let image = std::fs::read(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    let cap = (image.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: image, ..Default::default()
    };
    disk.submit_sync(&mut req).unwrap();
    disk
}

// i_dtime / NEXT_ORPHAN offset within an inode slot.
const I_OFF_DTIME: usize = 0x14;

fn read_next_orphan(m: &ext4::Mount, ino: u32) -> u32 {
    let (bytes, _off) = m.read_inode_bytes(ino).unwrap();
    u32::from_le_bytes([bytes[I_OFF_DTIME], bytes[I_OFF_DTIME + 1],
                        bytes[I_OFF_DTIME + 2], bytes[I_OFF_DTIME + 3]])
}

#[test]
fn create_anonymous_adds_to_on_disk_orphan_list() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0, "clean fs: empty list");
    let a = m.create_anonymous(2, 0o600).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), a, "head points at the new orphan");
    assert_eq!(read_next_orphan(&m, a), 0, "first orphan chains to 0 (list end)");
}

#[test]
fn second_orphan_chains_to_first() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let a = m.create_anonymous(2, 0o600).unwrap();
    let b = m.create_anonymous(2, 0o600).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), b, "head is the most-recent orphan");
    assert_eq!(read_next_orphan(&m, b), a, "b chains to a");
    assert_eq!(read_next_orphan(&m, a), 0, "a is the list tail");
}

#[test]
fn orphan_del_splices_middle() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let a = m.create_anonymous(2, 0o600).unwrap();
    let b = m.create_anonymous(2, 0o600).unwrap();
    let c = m.create_anonymous(2, 0o600).unwrap();
    // List head→…: c -> b -> a -> 0. Remove the middle (b).
    m.orphan_del(b).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), c, "head unchanged");
    assert_eq!(read_next_orphan(&m, c), a, "c now chains past b to a");
    assert_eq!(read_next_orphan(&m, a), 0, "tail intact");
}

#[test]
fn orphan_del_head_advances_sb() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let a = m.create_anonymous(2, 0o600).unwrap();
    let b = m.create_anonymous(2, 0o600).unwrap();
    m.orphan_del(b).unwrap(); // b is the head
    assert_eq!(m.read_sb_last_orphan().unwrap(), a, "head advanced to a");
}

#[test]
fn free_orphan_removes_from_list() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let pre_inodes = m.state_free_inodes();
    let a = m.create_anonymous(2, 0o600).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), a);
    m.free_orphan_inode(a).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), 0, "list empty after free");
    assert_eq!(m.state_free_inodes(), pre_inodes, "inode returned to pool");
}

#[test]
fn mount_time_cleanup_reclaims_leaked_orphan() {
    // Simulate a crash: create an O_TMPFILE orphan (nlink=0, on the list)
    // and never free it, then re-mount the SAME disk. orphan_cleanup must
    // reclaim it and empty the list.
    let disk = build_disk();
    let leaked;
    let pre_inodes;
    {
        let m = ext4::Mount::open(disk.clone()).unwrap();
        pre_inodes = m.state_free_inodes();
        leaked = m.create_anonymous(2, 0o600).unwrap();
        // Give it a data block so cleanup must also free blocks.
        let bs = m.sb.block_size as usize;
        m.append_block(leaked, &std::vec![0u8; bs]).unwrap();
        assert_eq!(m.read_sb_last_orphan().unwrap(), leaked);
        assert!(m.state_free_inodes() < pre_inodes, "inode consumed");
    }
    // Re-mount: Mount::open runs orphan_cleanup.
    let m2 = ext4::Mount::open(disk).unwrap();
    assert_eq!(m2.read_sb_last_orphan().unwrap(), 0, "cleanup emptied the list");
    assert_eq!(m2.state_free_inodes(), pre_inodes, "leaked inode reclaimed");
}

#[test]
fn orphan_file_feature_uses_slots_instead_of_legacy_superblock_chain() {
    let disk = build_orphan_file_disk();
    let pre_inodes;
    {
        let m = ext4::Mount::open(disk.clone()).unwrap();
        assert_ne!(m.sb.orphan_file_inum, 0);
        assert_eq!(m.read_sb_last_orphan().unwrap(), 0);
        pre_inodes = m.state_free_inodes();
        let ino = m.create_anonymous(2, 0o600).unwrap();
        assert_eq!(m.read_sb_last_orphan().unwrap(), 0, "orphan-file mount must not use legacy head");
        assert_ne!(ino, 0);
    }
    let m2 = ext4::Mount::open(disk).unwrap();
    assert_eq!(m2.state_free_inodes(), pre_inodes, "mount recovery reclaims orphan-file slot");
}

#[test]
fn oversized_orphan_file_is_rejected_before_its_data_blocks_are_scanned() {
    const MAX_BYTES_1K: u64 = 2 * 1024 * 1024;
    let disk = Arc::new(ReadSpy { inner: build_orphan_file_disk(), reads: Mutex::new(Vec::new()) });
    let m = ext4::Mount::open(disk.clone()).unwrap();
    assert_eq!(m.sb.block_size, 1024);
    let owner = m.sb.orphan_file_inum;
    let first = m.extent_map(owner).unwrap().first().expect("orphan-file extent").1;
    let first_sector = first * u64::from(m.sb.sectors_per_block());
    m.set_inode_size(owner, MAX_BYTES_1K + 1).unwrap();
    drop(m);
    disk.reads.lock().unwrap().clear();

    assert!(matches!(ext4::Mount::open(disk.clone()), Err(ext4::MountError::BadBlock)));
    assert!(!disk.reads.lock().unwrap().iter().any(|&(start, len)| {
        start <= first_sector && first_sector < start + u64::from(len)
    }), "admission must reject the corrupt size before reading orphan-file data");
}

fn disk_word(disk: &dyn BlockDevice, byte: u64) -> u32 {
    let sector = u64::from(SECTOR);
    let mut req = BlockRequest::new_read(byte / sector, 1, SECTOR);
    disk.submit_sync(&mut req).unwrap();
    let off = (byte % sector) as usize;
    u32::from_le_bytes(req.buffer[off..off + 4].try_into().unwrap())
}

fn persisted_orphan_file_record(m: &ext4::Mount, disk: &dyn BlockDevice, ino: u32) -> u64 {
    let bs = u64::from(m.sb.block_size);
    let file = m.read_inode(m.sb.orphan_file_inum).unwrap();
    let mut found = None;
    for (logical, physical, len, unwritten) in m.extent_map(file.ino).unwrap() {
        assert!(!unwritten);
        for offset in 0..u64::from(len).min(file.size.div_ceil(bs).saturating_sub(u64::from(logical))) {
            let block = physical + offset;
            let mut request = BlockRequest::new_read(block * bs / u64::from(SECTOR),
                (bs / u64::from(SECTOR)) as u32, SECTOR);
            disk.submit_sync(&mut request).unwrap();
            for (slot, bytes) in request.buffer[..bs as usize - 8].chunks_exact(4).enumerate() {
                if u32::from_le_bytes(bytes.try_into().unwrap()) == ino {
                    assert!(found.replace(block * bs + (slot * 4) as u64).is_none(), "duplicate persisted orphan record");
                }
            }
        }
    }
    found.expect("inode has a persisted orphan-file slot")
}

#[test]
fn failed_orphan_recovery_preserves_the_record_and_refuses_mount_until_retry() {
    use ext4::superblock::{INCOMPAT_RECOVER, SB_OFF_FEATURE_INCOMPAT,
        SB_OFF_LAST_ORPHAN, SB_OFF_STATE, SUPERBLOCK_OFFSET};
    use vfs::fs::FileSystem;
    for orphan_file in [false, true] {
        for linked in [false, true] {
            let disk = if orphan_file { build_orphan_file_disk() } else { build_disk() };
            let m = ext4::Mount::open(disk.clone()).unwrap();
            let before = m.state_free_inodes();
            let ino = if linked { m.create_file(2, b"linked", 0o600, 0, 0).unwrap() }
                else { m.create_anonymous(2, 0o600).unwrap() };
            let bs = u64::from(m.sb.block_size);
            m.write_at(ino, 0, &vec![0x41; 4 * bs as usize]).unwrap();
            if linked {
                m.set_inode_size(ino, bs).unwrap();
                m.orphan_add(ino).unwrap();
            }
            let record = if orphan_file { persisted_orphan_file_record(&m, &*disk, ino) }
                else { SUPERBLOCK_OFFSET + SB_OFF_LAST_ORPHAN as u64 };
            let free = m.state_free_blocks();
            assert_eq!(disk_word(&*disk, record), ino);
            drop(m);

            let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "").unwrap();
            let state = || disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_STATE as u64) as u16;
            let flags = || disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_FEATURE_INCOMPAT as u64);
            let dirty = (state(), flags());
            assert_ne!(dirty.1 & INCOMPAT_RECOVER, 0);
            fs.state().mount.fail_next_free_block_for_tests();
            let result = common::realize_sb_result(fs.clone(), fs.root(), 0, "ext4".into());
            assert!(matches!(result, Err(vfs::VfsError::Eio)), "orphan_file={orphan_file} linked={linked}");
            drop(fs);
            assert_eq!((state(), flags()), dirty, "failed mount must not mark the disk clean on Drop");
            assert_eq!(disk_word(&*disk, record), ino, "restart record persisted after failed mount");

            let m = ext4::Mount::open(disk.clone()).unwrap();
            assert_eq!(disk_word(&*disk, record), 0);
            assert_eq!(m.state_free_inodes(), if linked { before - 1 } else { before });
            assert!(m.state_free_blocks() >= free + if linked { 3 } else { 4 });
            if linked {
                let inode = m.read_inode(m.lookup_path(b"/linked").unwrap()).unwrap();
                assert_eq!(inode.size, bs);
                assert_eq!(inode.i_blocks, bs / u64::from(SECTOR));
                assert_eq!(m.read_file_block(&inode, 0).unwrap(), vec![0x41; bs as usize]);
            }
        }
    }
}

fn set_orphan_head(m: &ext4::Mount, ino: u32) {
    use ext4::superblock::{SB_OFF_LAST_ORPHAN, SUPERBLOCK_LEN, SUPERBLOCK_OFFSET};
    let mut sb = m.read_meta_byte_range(SUPERBLOCK_OFFSET, SUPERBLOCK_LEN).unwrap();
    sb[SB_OFF_LAST_ORPHAN..SB_OFF_LAST_ORPHAN + 4].copy_from_slice(&ino.to_le_bytes());
    ext4::csum::stamp_superblock_csum(&m.sb, &mut sb);
    m.metadata_write(SUPERBLOCK_OFFSET, &sb).unwrap();
}

fn set_filesystem_error(m: &ext4::Mount) {
    use ext4::superblock::{EXT4_ERROR_FS, SB_OFF_STATE, SUPERBLOCK_LEN, SUPERBLOCK_OFFSET};
    let mut sb = m.read_meta_byte_range(SUPERBLOCK_OFFSET, SUPERBLOCK_LEN).unwrap();
    let state = u16::from_le_bytes(sb[SB_OFF_STATE..SB_OFF_STATE + 2].try_into().unwrap());
    sb[SB_OFF_STATE..SB_OFF_STATE + 2].copy_from_slice(&(state | EXT4_ERROR_FS).to_le_bytes());
    ext4::csum::stamp_superblock_csum(&m.sb, &mut sb);
    m.metadata_write(SUPERBLOCK_OFFSET, &sb).unwrap();
}

fn set_orphan_file_recovery_error(m: &ext4::Mount) {
    use ext4::superblock::{
        EXT4_ERROR_FS, INCOMPAT_RECOVER, RO_COMPAT_ORPHAN_PRESENT, SB_OFF_FEATURE_INCOMPAT,
        SB_OFF_FEATURE_RO_COMPAT, SB_OFF_STATE, SUPERBLOCK_LEN, SUPERBLOCK_OFFSET,
    };
    let mut sb = m
        .read_meta_byte_range(SUPERBLOCK_OFFSET, SUPERBLOCK_LEN)
        .unwrap();
    let state = u16::from_le_bytes(sb[SB_OFF_STATE..SB_OFF_STATE + 2].try_into().unwrap());
    sb[SB_OFF_STATE..SB_OFF_STATE + 2].copy_from_slice(&(state | EXT4_ERROR_FS).to_le_bytes());
    let incompat = u32::from_le_bytes(
        sb[SB_OFF_FEATURE_INCOMPAT..SB_OFF_FEATURE_INCOMPAT + 4]
            .try_into()
            .unwrap(),
    );
    sb[SB_OFF_FEATURE_INCOMPAT..SB_OFF_FEATURE_INCOMPAT + 4]
        .copy_from_slice(&(incompat | INCOMPAT_RECOVER).to_le_bytes());
    let ro_compat = u32::from_le_bytes(
        sb[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .try_into()
            .unwrap(),
    );
    sb[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
        .copy_from_slice(&(ro_compat | RO_COMPAT_ORPHAN_PRESENT).to_le_bytes());
    ext4::csum::stamp_superblock_csum(&m.sb, &mut sb);
    m.metadata_write(SUPERBLOCK_OFFSET, &sb).unwrap();
}

#[test]
fn error_marked_writable_mount_clears_only_the_legacy_orphan_head() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let free_inodes = m.state_free_inodes();
    let ino = m.create_anonymous(2, 0o600).unwrap();
    m.append_block(ino, &std::vec![0x5a; m.sb.block_size as usize]).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), ino);
    set_filesystem_error(&m);
    drop(m);

    let reopened = ext4::Mount::open(disk).unwrap();
    assert_eq!(reopened.read_sb_last_orphan().unwrap(), 0);
    assert_eq!(reopened.state_free_inodes(), free_inodes - 1,
        "an error-marked filesystem must not reclaim the orphan inode");
    assert_eq!(reopened.read_inode(ino).unwrap().links_count, 0);
    assert!(!reopened.extent_map(ino).unwrap().is_empty());
}

#[test]
fn error_marked_readonly_mount_retains_the_legacy_orphan_head() {
    use ext4::superblock::{SB_OFF_LAST_ORPHAN, SUPERBLOCK_OFFSET};
    let disk = build_disk();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let ino = m.create_anonymous(2, 0o600).unwrap();
    set_filesystem_error(&m);
    drop(m);

    common::boot_hosted_pmm();
    let ty = vfs::fs::FsType::new("ext4", ext4::EXT4_SUPER_MAGIC.into(),
        vfs::fs::FsFlags::FS_REQUIRES_DEV, Box::new(|_, _, _, _, _, _| unreachable!()));
    let sb = ext4::rootfs::Ext4Mount::get_tree_bdev(ty, disk.clone(),
        vfs::new_encode_dev(vfs::mkdev(244, 92)).into(), "/dev/error-ro".into(), "",
        vfs::superblock::SB_RDONLY).unwrap();
    assert_eq!(disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_LAST_ORPHAN as u64), ino);
    assert!(sb.deactivate_super());
}

#[test]
fn error_marked_readonly_mount_retains_the_orphan_file_slot() {
    let disk = build_orphan_file_disk();
    let m = ext4::Mount::open(disk.clone()).unwrap();
    let ino = m.create_anonymous(2, 0o600).unwrap();
    m.append_block(ino, &std::vec![0x6b; m.sb.block_size as usize])
        .unwrap();
    let record = persisted_orphan_file_record(&m, &*disk, ino);
    set_orphan_file_recovery_error(&m);
    drop(m);

    common::boot_hosted_pmm();
    let ty = vfs::fs::FsType::new(
        "ext4",
        ext4::EXT4_SUPER_MAGIC.into(),
        vfs::fs::FsFlags::FS_REQUIRES_DEV,
        Box::new(|_, _, _, _, _, _| unreachable!()),
    );
    let sb = ext4::rootfs::Ext4Mount::get_tree_bdev(
        ty,
        disk.clone(),
        vfs::new_encode_dev(vfs::mkdev(244, 93)).into(),
        "/dev/error-orphan-file-ro".into(),
        "",
        vfs::superblock::SB_RDONLY,
    )
    .unwrap();
    assert_eq!(disk_word(&*disk, record), ino);
    assert!(sb.deactivate_super());
}

#[test]
fn malformed_orphan_heads_preserve_reserved_inodes_and_their_allocation_bits() {
    let initial = ext4::Mount::open(build_disk()).unwrap();
    let first = initial.sb.first_ino;
    let max = initial.sb.inodes_count;
    for ino in (1..first).rev().chain([max, max + 1, 1_700_000_000]) {
        let disk = build_disk();
        let m = ext4::Mount::open(disk.clone()).unwrap();
        let group = m.group_desc(0).unwrap();
        let bs = u64::from(m.sb.block_size);
        let allocation = |m: &ext4::Mount| m.read_meta_byte_range(group.inode_bitmap * bs, bs as usize).unwrap();
        let before = allocation(&m);
        let slot = (ino < first).then(|| m.read_inode_bytes(ino).unwrap().0);
        let free = m.state_free_inodes();
        set_orphan_head(&m, ino);
        drop(m);

        let m = ext4::Mount::open(disk).unwrap();
        assert_eq!(m.read_sb_last_orphan().unwrap(), 0, "orphan {ino}");
        assert_eq!(m.state_free_inodes(), free, "orphan {ino} altered free-inode count");
        assert_eq!(allocation(&m), before, "orphan {ino} altered inode allocation");
        if let Some(slot) = slot { assert_eq!(m.read_inode_bytes(ino).unwrap().0, slot, "orphan {ino}"); }
        assert!(m.error_record().count > 0, "orphan {ino} was not reported");
    }
}


#[test]
fn orphan_file_recovery_marker_tracks_writable_and_frozen_lifetimes() {
    use ext4::superblock::{RO_COMPAT_ORPHAN_PRESENT, SB_OFF_FEATURE_RO_COMPAT, SUPERBLOCK_OFFSET};
    let disk = build_orphan_file_disk();
    let fs = ext4::rootfs::Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs.clone(), None, 7, "freeze-orphans".into());
    let present = || disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_FEATURE_RO_COMPAT as u64) & RO_COMPAT_ORPHAN_PRESENT != 0;
    assert!(present());
    let m = &fs.state().mount;
    let ino = m.create_anonymous(2, 0o600).unwrap();
    sb.freeze_super().unwrap();
    assert!(present(), "a frozen snapshot still contains an orphan");
    let mut req = BlockRequest::new_read(0, disk.capacity_blocks() as u32, SECTOR);
    disk.submit_sync(&mut req).unwrap();
    let copy = common::crash::CrashDisk::new(&req.buffer, SECTOR);
    let ty = vfs::fs::FsType::new("ext4", ext4::EXT4_SUPER_MAGIC.into(), vfs::fs::FsFlags::FS_REQUIRES_DEV,
        Box::new(|_, _, _, _, _, _| unreachable!()));
    let ro = ext4::rootfs::Ext4Mount::get_tree_bdev(ty, copy.clone(), vfs::new_encode_dev(vfs::mkdev(244, 91)).into(),
        "/dev/snapshot".into(), "", vfs::superblock::SB_RDONLY).unwrap();
    assert_eq!(disk_word(&*copy, SUPERBLOCK_OFFSET + SB_OFF_FEATURE_RO_COMPAT as u64) & RO_COMPAT_ORPHAN_PRESENT, 0);
    assert!(ro.deactivate_super());
    sb.thaw_super().unwrap();
    m.free_orphan_inode(ino).unwrap();
    sb.sync_filesystem().unwrap();
    assert!(present(), "a writable mount may add another orphan");
    sb.freeze_super().unwrap();
    assert!(!present(), "checkpointed empty orphan file in the snapshot");
    sb.thaw_super().unwrap();
    assert!(present());
    sb.generic_shutdown_super();
    assert!(!present());
}

#[test]
fn final_orphan_cleanup_obeys_internal_freeze_admission() {
    use vfs::fs::FileSystem;
    common::boot_hosted_pmm();
    let fs = ext4::rootfs::Ext4Mount::open(build_disk()).unwrap();
    let sb = common::realize_sb(fs.clone(), fs.root(), 0, "orphan-admission".into());
    let file = fs.state().create_anonymous_at(b"/", 0o600).unwrap();
    let ino = file.ino() as u32;
    file.write(0, &[0x32]).unwrap();
    sb.freeze_super().unwrap();
    assert_eq!(fs.state().free_orphan_inode(ino), Err(vfs::VfsError::Ebusy));
    assert_eq!(fs.state().mount.read_inode(ino).unwrap().links_count, 0);
    assert_eq!(sb.sb_writers(), 0);
    sb.thaw_super().unwrap();
    fs.state().mount.run_journaled(ext4::JournalCredits::new(16, 2), |_| {
        fs.state().free_orphan_inode(ino).map_err(ext4::MountError::Quota)
    }).unwrap();
    assert_eq!(sb.sb_writers(), 0);
}

#[test]
fn readonly_remount_keeps_recovery_when_orphan_file_is_not_empty() {
    use ext4::superblock::{INCOMPAT_RECOVER, RO_COMPAT_ORPHAN_PRESENT,
        SB_OFF_FEATURE_INCOMPAT, SB_OFF_FEATURE_RO_COMPAT, SUPERBLOCK_OFFSET};
    let disk = build_orphan_file_disk();
    let fs = ext4::rootfs::Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs.clone(), None, 8, "readonly-orphans".into());
    let m = &fs.state().mount;
    let ino = m.create_anonymous(2, 0o600).unwrap();
    sb.reconfigure_super(vfs::superblock::SB_RDONLY, 0, "").unwrap();
    assert!(sb.is_readonly(), "recovery qualification must not reject remount-ro");
    assert_ne!(disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_FEATURE_INCOMPAT as u64) & INCOMPAT_RECOVER, 0);
    assert_ne!(disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_FEATURE_RO_COMPAT as u64) & RO_COMPAT_ORPHAN_PRESENT, 0);
    assert_eq!(m.read_inode(ino).unwrap().links_count, 0);
    assert!(m.error_record().count > 0);
}

#[test]
fn readonly_remount_clears_recovery_after_orphan_file_is_empty() {
    use ext4::superblock::{INCOMPAT_RECOVER, RO_COMPAT_ORPHAN_PRESENT,
        SB_OFF_FEATURE_INCOMPAT, SB_OFF_FEATURE_RO_COMPAT, SUPERBLOCK_OFFSET};
    let disk = build_orphan_file_disk();
    let fs = ext4::rootfs::Ext4Mount::open(disk.clone()).unwrap();
    let sb = common::realize_sb(fs.clone(), None, 9, "readonly-empty".into());
    sb.reconfigure_super(vfs::superblock::SB_RDONLY, 0, "").unwrap();
    assert_eq!(disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_FEATURE_INCOMPAT as u64) & INCOMPAT_RECOVER, 0);
    assert_eq!(disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_FEATURE_RO_COMPAT as u64) & RO_COMPAT_ORPHAN_PRESENT, 0);
    assert_eq!(fs.state().mount.error_record().count, 0);
    sb.reconfigure_super(0, vfs::superblock::SB_RDONLY, "").unwrap();
    assert_ne!(disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_FEATURE_INCOMPAT as u64) & INCOMPAT_RECOVER, 0);
    assert_ne!(disk_word(&*disk, SUPERBLOCK_OFFSET + SB_OFF_FEATURE_RO_COMPAT as u64) & RO_COMPAT_ORPHAN_PRESENT, 0);
}

#[test]
fn a_full_orphan_file_falls_back_to_the_legacy_chain() {
    let m = ext4::Mount::open(build_orphan_file_disk()).unwrap();
    let file = m.read_inode(m.sb.orphan_file_inum).unwrap();
    let slots = file.size / u64::from(m.sb.block_size) * u64::from((m.sb.block_size - 8) / 4);
    for _ in 0..slots { m.create_anonymous(2, 0o600).unwrap(); }
    let fallback = m.create_anonymous(2, 0o600).unwrap();
    assert_eq!(m.read_sb_last_orphan().unwrap(), fallback);
}
