use super::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;

const IMAGE: &[u8] = include_bytes!("../../../../tests/mini-j.img");
const SECTOR: u32 = 512;

/// A device that counts its durability barriers and forwards everything
/// else. The flush COUNT is the whole point: `wait` is not observable from
/// the return value, only from how much I/O the pass spends.
struct CountingDev {
    inner: Arc<MemDisk<TaskList>>,
    flushes: AtomicUsize,
    writes: AtomicUsize,
}

impl BlockDevice for CountingDev {
    fn block_size(&self) -> u32 { self.inner.block_size() }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit_sync(&self, req: &mut BlockRequest) -> block::types::KResult<()> {
        if !matches!(req.op, BlockOp::Read | BlockOp::Flush) {
            self.writes.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.submit_sync(req)
    }
    fn flush(&self) -> block::types::KResult<()> {
        self.flushes.fetch_add(1, Ordering::SeqCst);
        self.inner.flush()
    }
}

fn image_dev(image: Vec<u8>) -> Arc<CountingDev> {
    let cap = (image.len() as u64) / (SECTOR as u64);
    let inner: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: image, ..Default::default()
    };
    inner.submit_sync(&mut req).unwrap();
    Arc::new(CountingDev {
        inner,
        flushes: AtomicUsize::new(0),
        writes: AtomicUsize::new(0),
    })
}

fn fresh_dev() -> Arc<CountingDev> { image_dev(Vec::from(IMAGE)) }

#[test]
fn mmp_open_errors_are_precise_without_remapping_other_mount_failures() {
    assert_eq!(open_error(crate::MountError::MmpBadMagic), vfs::VfsError::Euclean);
    assert_eq!(open_error(crate::MountError::MmpBadChecksum), vfs::VfsError::Ebadmsg);
    assert_eq!(open_error(crate::MountError::MmpInvalidBlock), vfs::VfsError::Einval);
    assert_eq!(open_error(crate::MountError::MultipleMount), vfs::VfsError::Ebusy);
    assert_eq!(open_error(crate::MountError::NotFound), vfs::VfsError::Einval);
}

/// Dropping the filesystem constructor is not unmount. The VFS superblock's
/// final active-reference path is the only owner allowed to call `put_super`.
#[test]
fn dropping_an_unpublished_filesystem_does_not_run_superblock_shutdown() {
    let dev = fresh_dev();
    let mount = Ext4Mount::open(dev.clone() as Arc<dyn BlockDevice>).unwrap();
    dev.writes.store(0, Ordering::SeqCst);

    drop(mount);

    assert_eq!(dev.writes.load(Ordering::SeqCst), 0,
        "dropping a constructor must not perform filesystem teardown I/O");
}

/// The low-level mount object likewise owns no fallback commit. A caller that
/// bypasses the VFS must request durability explicitly instead of obtaining a
/// second, error-discarding finalizer from Rust object destruction.
#[test]
fn dropping_a_low_level_mount_does_not_commit_a_running_transaction() {
    let dev = fresh_dev();
    let mount = crate::Mount::open(dev.clone() as Arc<dyn BlockDevice>).unwrap();
    mount.begin_batch();
    mount.create_file(2, b"unpublished", 0o600, 0, 0).unwrap();
    dev.writes.store(0, Ordering::SeqCst);

    drop(mount);

    assert_eq!(dev.writes.load(Ordering::SeqCst), 0,
        "dropping a low-level mount must not commit behind its caller");
}

#[test]
fn readonly_transition_reaches_the_message_consumer() {
    let dev = fresh_dev();
    let mount = crate::Mount::open(dev as Arc<dyn BlockDevice>).unwrap();
    assert_eq!(mount.msg_count(), 0);
    mount.mark_state_readonly().unwrap();
    assert_eq!(mount.msg_count(), 1);
}

#[test]
fn superblock_shutdown_reaches_the_unmount_message_consumer() {
    let dev = fresh_dev();
    let fs = Ext4Mount::open(dev as Arc<dyn BlockDevice>).unwrap();
    let mount = Arc::clone(&fs.state().mount);
    assert_eq!(mount.msg_count(), 0);
    fs.super_ops().unwrap().put_super();
    assert_eq!(mount.msg_count(), 1);
}

const SELECTED_COPY_1K: u32 = 1500;

fn dev_with_superblock_copy(block: usize) -> Arc<CountingDev> {
    const BLOCK: usize = 1024;
    let mut image = Vec::from(IMAGE);
    let mut superblock = Vec::from(&image[BLOCK..2 * BLOCK]);
    let parsed = crate::Superblock::parse(&superblock).unwrap();
    assert!(block + 1 < parsed.blocks_count() as usize);

    let descriptor_size = crate::gdt::desc_size_for(&parsed) as usize;
    let descriptor_len = parsed.group_count() as usize * descriptor_size;
    let mut descriptors = Vec::from(&image[2 * BLOCK..2 * BLOCK + descriptor_len]);
    let mut descriptor = crate::gdt::parse_descriptor(&descriptors, 0, &parsed).unwrap();
    let bitmap_off = descriptor.block_bitmap as usize * BLOCK;
    let bitmap = &mut image[bitmap_off..bitmap_off + BLOCK];
    for reserved in [block, block + 1] {
        let bit = reserved - parsed.first_data_block as usize;
        assert_eq!(bitmap[bit / 8] & (1 << (bit % 8)), 0, "selected copy must use free media");
        bitmap[bit / 8] |= 1 << (bit % 8);
    }

    let free = parsed.free_blocks_count.checked_sub(2).unwrap();
    superblock[crate::superblock::SB_OFF_FREE_BLOCKS_LO..crate::superblock::SB_OFF_FREE_BLOCKS_LO + 4]
        .copy_from_slice(&(free as u32).to_le_bytes());
    superblock[crate::superblock::SB_OFF_FREE_BLOCKS_HI..crate::superblock::SB_OFF_FREE_BLOCKS_HI + 4]
        .copy_from_slice(&((free >> 32) as u32).to_le_bytes());
    let parsed = crate::Superblock::parse(&superblock).unwrap();
    descriptor.free_clusters_count = descriptor.free_clusters_count.checked_sub(2).unwrap();
    crate::gdt::write_descriptor_counters(&mut descriptors, 0, &parsed, &descriptor).unwrap();
    crate::csum::set_block_bitmap_csum(&parsed, &mut descriptors, 0, bitmap);
    crate::csum::stamp_group_desc_csum(&parsed, &mut descriptors, 0);
    crate::csum::stamp_superblock_csum(&parsed, &mut superblock);

    image[BLOCK..2 * BLOCK].copy_from_slice(&superblock);
    image[2 * BLOCK..2 * BLOCK + descriptor_len].copy_from_slice(&descriptors);
    image[block * BLOCK..(block + 1) * BLOCK].copy_from_slice(&superblock);
    image[(block + 1) * BLOCK..(block + 1) * BLOCK + descriptor_len]
        .copy_from_slice(&descriptors);
    image_dev(image)
}

fn dev_with_uid16_default() -> Arc<CountingDev> {
    const SB: usize = 1024;
    let mut image = Vec::from(IMAGE);
    let off = SB + crate::superblock::SB_OFF_DEFAULT_MOUNT_OPTS;
    let mut options = u32::from_le_bytes(image[off..off + 4].try_into().unwrap());
    options |= crate::superblock::DEFM_UID16;
    image[off..off + 4].copy_from_slice(&options.to_le_bytes());
    let sb = crate::Superblock::parse(&image[SB..SB + crate::superblock::SUPERBLOCK_LEN]).unwrap();
    crate::csum::stamp_superblock_csum(
        &sb, &mut image[SB..SB + crate::superblock::SUPERBLOCK_LEN],
    );
    image_dev(image)
}

#[test]
fn statfs_df_modes_count_the_internal_journal_and_group_metadata() {
    // dumpe2fs on mini-j.img reports 2048 blocks and 1108 overhead clusters.
    let mut free = None;
    for (options, total) in [("", 940), ("bsddf", 940), ("minixdf", 2048),
                             ("minixdf,bsddf", 940), ("bsddf,minixdf", 2048)] {
        let fs = Ext4Mount::open_with_data(fresh_dev(), None, options).unwrap();
        let stat = fs.super_ops().unwrap().statfs().unwrap();
        assert_eq!(stat.f_blocks, total, "{options}");
        let counts = (stat.f_bfree, stat.f_bavail);
        assert_eq!(*free.get_or_insert(counts), counts);
    }
}

/// The non-waiting pass starts the commit and stops there. Before the split
/// it also flushed the device, so the two passes the sync path issues cost
/// two full device flushes per mount for one `sync(2)`.
#[test]
fn nowait_sync_fs_starts_the_commit_without_a_device_barrier() {
    let dev = fresh_dev();
    let m = Ext4Mount::open(dev.clone() as Arc<dyn BlockDevice>).unwrap();
    let ops = m.super_ops().expect("ext4 super_ops");
    dev.flushes.store(0, Ordering::SeqCst);

    ops.sync_fs(false).expect("nowait pass");
    assert_eq!(dev.flushes.load(Ordering::SeqCst), 0,
        "the pass that does not wait takes no device barrier");
}

/// The waiting pass is the one that owes the barrier, and owes exactly one.
#[test]
fn waiting_sync_fs_takes_exactly_one_device_barrier() {
    let dev = fresh_dev();
    let m = Ext4Mount::open(dev.clone() as Arc<dyn BlockDevice>).unwrap();
    let ops = m.super_ops().expect("ext4 super_ops");
    dev.flushes.store(0, Ordering::SeqCst);

    ops.sync_fs(true).expect("waiting pass");
    assert_eq!(dev.flushes.load(Ordering::SeqCst), 1,
        "the waiting pass takes the barrier, once");
}

/// The pair as the sync path actually issues it: one barrier for the whole
/// filesystem, not one per pass.
#[test]
fn a_full_sync_pass_pair_costs_one_device_barrier() {
    let dev = fresh_dev();
    let m = Ext4Mount::open(dev.clone() as Arc<dyn BlockDevice>).unwrap();
    let ops = m.super_ops().expect("ext4 super_ops");
    dev.flushes.store(0, Ordering::SeqCst);

    ops.sync_fs(false).expect("nowait pass");
    ops.sync_fs(true).expect("waiting pass");
    assert_eq!(dev.flushes.load(Ordering::SeqCst), 1,
        "one whole-filesystem sync, one device barrier");
}

/// A completed batched commit already flushed its checkpoint targets
/// before publishing the clean journal superblock.  The batch owner must
/// not add another device barrier after that ordered publication.
#[test]
fn batched_commit_does_not_repeat_the_checkpoint_barrier() {
    let dev = fresh_dev();
    let m = Ext4Mount::open(dev.clone() as Arc<dyn BlockDevice>).unwrap();
    m.state().mount.begin_batch();
    let root = m.state().mount.lookup_path(b"/").expect("root");
    dev.flushes.store(0, Ordering::SeqCst);

    m.state().mount.create_file(root, b"barrier-once", 0o644, 0, 0)
        .expect("create");
    m.state().mount.commit_batch().expect("commit");

    assert_eq!(dev.flushes.load(Ordering::SeqCst), 1,
        "checkpoint target durability is fenced once");
}

/// The periodic owner may finish the journal commit without waiting for
/// home-block writeback; an explicit owner must then drain that retained
/// transaction before returning.
#[test]
fn background_commit_defers_home_checkpoint_until_explicit_wait() {
    let dev = fresh_dev();
    let m = Ext4Mount::open(dev.clone() as Arc<dyn BlockDevice>).unwrap();
    m.state().mount.begin_batch();
    let root = m.state().mount.lookup_path(b"/").expect("root");
    dev.flushes.store(0, Ordering::SeqCst);

    m.state().mount.create_file(root, b"checkpoint-later", 0o644, 0, 0)
        .expect("create");
    m.state().mount.commit_batch_background().expect("background commit");
    assert_eq!(dev.flushes.load(Ordering::SeqCst), 0,
        "write-through publication needs no device barrier");

    m.state().mount.commit_batch().expect("explicit checkpoint");
    assert_eq!(dev.flushes.load(Ordering::SeqCst), 1,
        "explicit durability adds the retained home-block barrier");
}

/// Linux jbd2 keeps every committed-but-not-checkpointed transaction on
/// the checkpoint list.  Two periodic commits must therefore both reach
/// home blocks when one later synchronous pass drains the list; retaining
/// only the newest transaction would lose the first directory entry.
#[test]
fn multiple_background_commits_checkpoint_in_order() {
    let dev = fresh_dev();
    let m = Ext4Mount::open(dev.clone() as Arc<dyn BlockDevice>).unwrap();
    let root = m.state().mount.lookup_path(b"/").expect("root");
    dev.flushes.store(0, Ordering::SeqCst);

    m.state().mount.begin_batch();
    m.state().mount.create_file(root, b"checkpoint-first", 0o644, 0, 0)
        .expect("first create");
    m.state().mount.commit_batch_background().expect("first background commit");
    assert_eq!(dev.flushes.load(Ordering::SeqCst), 0,
        "the first background commit needs no explicit device flush on MemDisk");

    m.state().mount.begin_batch();
    m.state().mount.create_file(root, b"checkpoint-second", 0o644, 0, 0)
        .expect("second create");
    m.state().mount.commit_batch_background().expect("second background commit");
    assert_eq!(dev.flushes.load(Ordering::SeqCst), 1,
        "the later background commit makes its publication durable without checkpointing homes");

    m.state().mount.commit_batch().expect("checkpoint all background commits");
    assert_eq!(dev.flushes.load(Ordering::SeqCst), 2,
        "one explicit checkpoint drains the whole pending list");
    drop(m);

    let reopened = Ext4Mount::open(dev as Arc<dyn BlockDevice>).expect("reopen");
    assert!(reopened.state().mount.lookup_path(b"/checkpoint-first").is_ok(),
        "the oldest pending transaction reached its home directory block");
    assert!(reopened.state().mount.lookup_path(b"/checkpoint-second").is_ok(),
        "the newest pending transaction reached its home directory block");
}

/// `-o nobarrier` reaches the device, not just the option state.
#[test]
fn nobarrier_removes_the_device_flush_a_full_sync_would_take() {
    let dev = fresh_dev();
    let m = Ext4Mount::open_with_data(dev.clone() as Arc<dyn BlockDevice>, None, "nobarrier")
        .expect("nobarrier mounts");
    let ops = m.super_ops().expect("ext4 super_ops");
    dev.flushes.store(0, Ordering::SeqCst);
    ops.sync_fs(false).expect("nowait pass");
    ops.sync_fs(true).expect("waiting pass");
    assert_eq!(dev.flushes.load(Ordering::SeqCst), 0,
        "a nobarrier mount takes no device flush");
}

/// An option value the filesystem does not have fails the mount instead of
/// being swallowed. `errors=remount-rw` is not a value; it used to mount.
#[test]
fn an_unknown_option_value_fails_the_mount() {
    let dev = fresh_dev() as Arc<dyn BlockDevice>;
    assert!(Ext4Mount::open_with_data(dev.clone(), None, "errors=remount-rw").is_err());
    assert!(Ext4Mount::open_with_data(dev.clone(), None, "data=sideways").is_err());
    assert!(Ext4Mount::open_with_data(dev.clone(), None, "journal_ioprio=8").is_err());
    assert!(Ext4Mount::open_with_data(dev.clone(), None, "commit=notanumber").is_err());
    assert!(Ext4Mount::open_with_data(dev, None, "errors=panic").is_ok());
}

/// Linux seeds ext4's active error handling from `s_errors`, then lets an
/// explicit `errors=` mount option replace only that policy.  The shipped
/// image says `continue`; silently replacing it with the Rust default
/// `remount-ro` turns one failed metadata operation into a dead rootfs.
#[test]
fn on_disk_error_policy_is_the_mount_baseline_and_errors_option_overrides_it() {
    let inherited = Ext4Mount::open(fresh_dev() as Arc<dyn BlockDevice>)
        .expect("mount inherits mini-j s_errors=continue");
    assert_eq!(inherited.state().opts().behaviour.errors,
        crate::mount_opts::ErrorsPolicy::Continue);

    let overridden = Ext4Mount::open_with_data(
        fresh_dev() as Arc<dyn BlockDevice>, None, "errors=remount-ro")
        .expect("explicit errors=remount-ro mounts");
    assert_eq!(overridden.state().opts().behaviour.errors,
        crate::mount_opts::ErrorsPolicy::RemountRo);
}

/// The options a root filesystem is actually mounted with reach the state
/// their consumers read, and the ones the string did not name keep their
/// defaults.
#[test]
fn the_behavioural_options_land_where_their_consumers_read_them() {
    let dev = fresh_dev() as Arc<dyn BlockDevice>;
    let m = Ext4Mount::open_with_data(dev, None,
        "errors=continue,commit=30,max_dir_size_kb=64,nodelalloc,discard,noload,debug")
        .expect("mounts");
    let b = m.state().opts().behaviour;
    assert_eq!(b.errors, crate::mount_opts::ErrorsPolicy::Continue);
    assert_eq!(b.commit_secs, 30);
    assert_eq!(b.max_dir_size_bytes(), Some(64 * 1024));
    assert!(!b.delalloc);
    assert!(b.discard);
    assert!(b.noload);
    assert!(b.debug);
    assert!(b.barrier, "an option the string did not name keeps its default");
    assert_eq!(b.data, crate::mount_opts::DataMode::Writeback, "noload has no active data journal");
}

#[test]
fn wanted_inode_tail_is_validated_and_written_by_the_canonical_mount_owner() {
    let fs = Ext4Mount::open_with_data(
        fresh_dev() as Arc<dyn BlockDevice>, None, "debug_want_extra_isize=64",
    ).expect("64 extra bytes fit a 256-byte inode");
    assert_eq!(fs.state().opts().behaviour.want_extra_isize, 64);

    let mount = &fs.state().mount;
    let ino = mount.alloc_inode(2).expect("free inode");
    mount.init_inode(2, ino, crate::inode::S_IFREG | 0o600, 1, 0, 0)
        .expect("initialize inode");
    let raw = mount.read_inode_bytes(ino).expect("read new inode").0;
    assert_eq!(u16::from_le_bytes([
        raw[crate::layout::I_EXTRA_ISIZE], raw[crate::layout::I_EXTRA_ISIZE + 1],
    ]), 64);

    assert!(Ext4Mount::open_with_data(
        fresh_dev() as Arc<dyn BlockDevice>, None, "debug_want_extra_isize=130",
    ).is_err(), "an inode tail cannot exceed the inode geometry");
}

#[test]
fn nouid32_is_one_mount_policy_for_inode_create_update_and_read() {
    let fs = Ext4Mount::open_with_data(
        fresh_dev() as Arc<dyn BlockDevice>, None, "nouid32",
    ).expect("mount with legacy owners");
    let mount = &fs.state().mount;
    let ino = mount.alloc_inode(2).expect("free inode");
    let created = mount.init_inode(
        2, ino, crate::inode::S_IFREG | 0o600, 1, 0x0001_2345, 0x0002_BEEF,
    ).expect("initialize inode");
    assert_eq!(created.uid, vfs::idmap::OVERFLOW_UID);
    assert_eq!(created.gid, vfs::idmap::OVERFLOW_GID);

    let raw = mount.read_inode_bytes(ino).expect("read created inode").0;
    assert_eq!(u16::from_le_bytes(raw[0x02..0x04].try_into().unwrap()), vfs::idmap::OVERFLOW_UID as u16);
    assert_eq!(u16::from_le_bytes(raw[0x18..0x1A].try_into().unwrap()), vfs::idmap::OVERFLOW_GID as u16);
    assert_eq!(&raw[0x78..0x7C], &[0, 0, 0, 0]);

    mount.persist_inode_meta(ino, created.mode, 0x0003_1111, 0x0004_2222,
        created.atime, created.mtime, created.ctime).expect("update inode owner");
    let updated = mount.read_inode(ino).expect("read updated inode");
    assert_eq!(updated.uid, vfs::idmap::OVERFLOW_UID);
    assert_eq!(updated.gid, vfs::idmap::OVERFLOW_GID);
    let raw = mount.read_inode_bytes(ino).expect("read updated bytes").0;
    assert_eq!(&raw[0x78..0x7C], &[0, 0, 0, 0]);
}

#[test]
fn on_disk_uid16_default_selects_the_same_owner_policy() {
    let fs = Ext4Mount::open_with_data(
        dev_with_uid16_default() as Arc<dyn BlockDevice>, None, "",
    ).expect("mount with on-disk legacy-owner default");
    assert!(fs.state().opts().behaviour.no_uid32);
}

#[test]
fn sb_selected_copy_and_primary_share_one_superblock_mutation() {
    let fs = Ext4Mount::open_with_data(
        dev_with_superblock_copy(SELECTED_COPY_1K as usize) as Arc<dyn BlockDevice>,
        None, "sb=1500,noload",
    ).expect("mount from selected superblock copy");
    let mount = &fs.state().mount;
    assert_eq!(mount.superblock_offset(), u64::from(SELECTED_COPY_1K) * 1024);
    assert_eq!(mount.gdt_byte_offset(), u64::from(SELECTED_COPY_1K + 1) * 1024);
    assert_eq!(mount.group_desc(0).expect("selected GDT").inode_table, 50);

    let label = *b"selected-copy\0\0\0";
    mount.persist_fs_label(&label).expect("write selected superblock");
    let selected = mount.read_meta_byte_range(
        mount.superblock_offset() + crate::superblock::SB_OFF_VOLUME_NAME as u64,
        crate::superblock::EXT4_LABEL_MAX,
    ).expect("selected label");
    let primary = mount.read_meta_byte_range(
        crate::superblock::SUPERBLOCK_OFFSET + crate::superblock::SB_OFF_VOLUME_NAME as u64,
        crate::superblock::EXT4_LABEL_MAX,
    ).expect("primary label");
    assert_eq!(selected, label);
    assert_eq!(primary, label, "the selected copy cannot become a second mutable owner");

    let uuid = *b"new-oxide-uuid!!";
    mount.persist_fs_uuid(&uuid).expect("write UUID copies");
    let selected = mount.read_meta_byte_range(
        mount.superblock_offset() + crate::superblock::SB_OFF_UUID as u64, 16,
    ).expect("selected UUID");
    let primary = mount.read_meta_byte_range(
        crate::superblock::SUPERBLOCK_OFFSET + crate::superblock::SB_OFF_UUID as u64, 16,
    ).expect("primary UUID");
    assert_eq!(selected, uuid);
    assert_eq!(primary, uuid, "UUID must use the shared all-copy mutation owner");

    let mut tune = vfs::Ext4TuneParams::default();
    tune.set_flags = vfs::EXT4_TUNE_FL_RESERVED_BLOCKS;
    tune.reserved_blocks = 9;
    tune = mount.validate_tune(tune).expect("validate tune");
    mount.set_tune(&tune).expect("write tune copies");
    let selected = mount.read_meta_byte_range(
        mount.superblock_offset() + crate::superblock::SB_OFF_R_BLOCKS_LO as u64, 4,
    ).expect("selected reserve");
    let primary = mount.read_meta_byte_range(
        crate::superblock::SUPERBLOCK_OFFSET + crate::superblock::SB_OFF_R_BLOCKS_LO as u64, 4,
    ).expect("primary reserve");
    assert_eq!(selected, 9u32.to_le_bytes());
    assert_eq!(primary, 9u32.to_le_bytes(), "tune fields must use the shared all-copy owner");
}

#[test]
fn sb_tune_mutation_updates_selected_copy_and_primary() {
    let fs = Ext4Mount::open_with_data(
        dev_with_superblock_copy(SELECTED_COPY_1K as usize) as Arc<dyn BlockDevice>,
        None, "sb=1500,noload",
    ).expect("mount from selected superblock copy");
    let mount = &fs.state().mount;
    let mut tune = vfs::Ext4TuneParams::default();
    tune.set_flags = vfs::EXT4_TUNE_FL_RESERVED_BLOCKS;
    tune.reserved_blocks = 11;
    tune = mount.validate_tune(tune).expect("validate tune");
    mount.set_tune(&tune).expect("write tune copies");
    let selected = mount.read_meta_byte_range(
        mount.superblock_offset() + crate::superblock::SB_OFF_R_BLOCKS_LO as u64, 4,
    ).expect("selected reserve");
    let primary = mount.read_meta_byte_range(
        crate::superblock::SUPERBLOCK_OFFSET + crate::superblock::SB_OFF_R_BLOCKS_LO as u64, 4,
    ).expect("primary reserve");
    assert_eq!(selected, 11u32.to_le_bytes());
    assert_eq!(primary, 11u32.to_le_bytes(), "tune must update every superblock copy");
}
