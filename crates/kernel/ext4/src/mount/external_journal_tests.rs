use alloc::sync::Arc;
use alloc::vec::Vec;

use block::{BlockDevice, BlockRequest, MemDisk};

use crate::{Mount, StagedBlock};
use crate::superblock::{INCOMPAT_JOURNAL_DEV, SB_OFF_BLOCKS_HI, SB_OFF_BLOCKS_LO,
    SB_OFF_FEATURE_COMPAT, SB_OFF_FEATURE_INCOMPAT, SB_OFF_FEATURE_RO_COMPAT,
    SB_OFF_JOURNAL_DEV, SB_OFF_JOURNAL_INUM, SB_OFF_JOURNAL_UUID, SB_OFF_UUID,
    SUPERBLOCK_LEN, SUPERBLOCK_OFFSET, Superblock};

const BS: usize = 1024;
const INTERNAL_JOURNAL: usize = 32;
const EXTERNAL_START: usize = 2;

fn write_image(disk: &Arc<MemDisk<sync::TaskList>>, image: Vec<u8>) {
    disk.submit_sync(&mut BlockRequest::new_write(0, (image.len() / 512) as u32, image)).unwrap();
}

fn read_block(disk: &dyn BlockDevice, fs_block: u64) -> Vec<u8> {
    let mut request = BlockRequest::new_read(fs_block * 2, 2, 512);
    disk.submit_sync(&mut request).unwrap();
    request.buffer
}

fn fixture() -> (Arc<MemDisk<sync::TaskList>>, Arc<MemDisk<sync::TaskList>>, u32) {
    let source = include_bytes!("../../tests/mini-j.img");
    let mut filesystem = source.to_vec();
    let mut journal = source.to_vec();
    let fs_sb = &mut filesystem[SUPERBLOCK_OFFSET as usize..SUPERBLOCK_OFFSET as usize + SUPERBLOCK_LEN];
    let mut uuid = [0; 16];
    uuid.copy_from_slice(&fs_sb[SB_OFF_UUID..SB_OFF_UUID + 16]);
    fs_sb[SB_OFF_JOURNAL_UUID..SB_OFF_JOURNAL_UUID + 16].copy_from_slice(&uuid);
    fs_sb[SB_OFF_JOURNAL_INUM..SB_OFF_JOURNAL_INUM + 4].fill(0);
    fs_sb[SB_OFF_JOURNAL_DEV..SB_OFF_JOURNAL_DEV + 4].fill(0);
    let parsed = Superblock::parse(fs_sb).unwrap();
    crate::csum::stamp_superblock_csum(&parsed, fs_sb);

    let off = INTERNAL_JOURNAL * BS + crate::jbd2::superblock::MAXLEN_OFFSET;
    let maxlen = u32::from_be_bytes(source[off..off + 4]
        .try_into().unwrap());
    let bytes = maxlen as usize * BS;
    let log = source[INTERNAL_JOURNAL * BS..INTERNAL_JOURNAL * BS + bytes].to_vec();
    journal[EXTERNAL_START * BS..EXTERNAL_START * BS + bytes].copy_from_slice(&log);
    let journal_sb = &mut journal[SUPERBLOCK_OFFSET as usize..SUPERBLOCK_OFFSET as usize + SUPERBLOCK_LEN];
    journal_sb[SB_OFF_BLOCKS_LO..SB_OFF_BLOCKS_LO + 4].copy_from_slice(&maxlen.to_le_bytes());
    journal_sb[SB_OFF_BLOCKS_HI..SB_OFF_BLOCKS_HI + 4].fill(0);
    journal_sb[SB_OFF_UUID..SB_OFF_UUID + 16].copy_from_slice(&uuid);
    journal_sb[SB_OFF_FEATURE_COMPAT..SB_OFF_FEATURE_COMPAT + 4].fill(0);
    journal_sb[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4].fill(0);
    let incompat = INCOMPAT_JOURNAL_DEV;
    journal_sb[SB_OFF_FEATURE_INCOMPAT..SB_OFF_FEATURE_INCOMPAT + 4]
        .copy_from_slice(&incompat.to_le_bytes());
    let parsed = Superblock::parse(journal_sb).unwrap();
    crate::csum::stamp_superblock_csum(&parsed, journal_sb);

    let fs_disk = MemDisk::<sync::TaskList>::new(512, (filesystem.len() / 512) as u64);
    let journal_disk = MemDisk::<sync::TaskList>::new(512, (journal.len() / 512) as u64);
    write_image(&fs_disk, filesystem);
    write_image(&journal_disk, journal);
    (fs_disk, journal_disk, maxlen)
}

#[test]
fn external_journal_has_one_claim_and_separate_log_and_home_devices() {
    const NAME: &str = "ext4-external-journal-fixture";
    let (filesystem, journal, _) = fixture();
    assert_ne!(block::registry::register(NAME, journal.clone()), 0);
    let claim = block::registry::claim_target(NAME).unwrap();
    let dev_t = claim.dev_t();
    drop(claim);

    let defaults = Mount::behaviour_from_device(&*filesystem).unwrap();
    let mut ctx = crate::mount_opts::parse_data(
        "journal_path=/dev/ext4-external-journal-fixture", defaults,
    ).unwrap();
    let mount = Mount::open_with_options(filesystem.clone(), false, &mut ctx, false).unwrap();
    assert_eq!(mount.sb.journal_dev, dev_t, "successful override becomes the fs authority");
    assert!(!block::registry::unregister(NAME), "mount claim prevents journal removal");

    let old_internal = read_block(&*filesystem, INTERNAL_JOURNAL as u64);
    let old_home = read_block(&*filesystem, 120);
    let payload = alloc::vec![0xa6; BS];
    mount.txn_acquire();
    mount.commit_metadata_deferred(alloc::vec![StagedBlock { target_lba: 120, data: payload.clone() }]).unwrap();
    assert_eq!(read_block(&*filesystem, INTERNAL_JOURNAL as u64), old_internal,
        "external JBD2 traffic must not fall back to the old internal inode");
    assert_eq!(read_block(&*filesystem, 120), old_home,
        "home data remains deferred until checkpoint");
    assert!(crate::jbd2::JournalSuperblock::parse(&read_block(&*journal, EXTERNAL_START as u64))
        .unwrap().needs_recovery());
    mount.checkpoint_pending().unwrap();
    mount.txn_release();
    assert_eq!(read_block(&*filesystem, 120), payload, "checkpoint targets the filesystem device");
    drop(mount);
    let reopened = Mount::open(filesystem).expect("persisted s_journal_dev resolves without an override");
    assert!(!block::registry::unregister(NAME), "reopened on-disk selection owns the same claim");
    drop(reopened);
    assert!(block::registry::unregister(NAME), "dropping the mount releases its sole claim");
}

#[test]
fn external_journal_uuid_mismatch_is_rejected_before_mount_publication() {
    const NAME: &str = "ext4-external-journal-bad-uuid";
    let (filesystem, journal, _) = fixture();
    let mut request = BlockRequest::new_read(2, 2, 512);
    journal.submit_sync(&mut request).unwrap();
    request.buffer[SB_OFF_UUID] ^= 1;
    let parsed = Superblock::parse(&request.buffer).unwrap();
    crate::csum::stamp_superblock_csum(&parsed, &mut request.buffer);
    journal.submit_sync(&mut BlockRequest::new_write(2, 2, request.buffer)).unwrap();
    assert_ne!(block::registry::register(NAME, journal), 0);
    let defaults = Mount::behaviour_from_device(&*filesystem).unwrap();
    let mut ctx = crate::mount_opts::parse_data(
        "journal_path=/dev/ext4-external-journal-bad-uuid", defaults,
    ).unwrap();
    assert!(Mount::open_with_options(filesystem, false, &mut ctx, false).is_err());
    assert!(block::registry::unregister(NAME), "failed open releases its temporary claim");
}

#[test]
fn fsmap_reports_external_log_on_its_canonical_claimed_device() {
    const NAME: &str = "ext4-external-journal-fsmap";
    const DATA_DEV: u32 = 0x00ff_fffe;
    let (filesystem, journal, maxlen) = fixture();
    assert_ne!(block::registry::register(NAME, journal), 0);
    let defaults = Mount::behaviour_from_device(&*filesystem).unwrap();
    let mut ctx = crate::mount_opts::parse_data(
        "journal_path=/dev/ext4-external-journal-fsmap", defaults,
    ).unwrap();
    let mount = Mount::open_with_options(filesystem, false, &mut ctx, false).unwrap();
    let journal_dev = match &mount.journal_backing {
        crate::mount::JournalBacking::External { claim, .. } => claim.dev_t(),
        _ => panic!("external journal backing"),
    };
    let request = vfs::file_ops::FsmapRequest { count: u32::MAX,
        high: vfs::file_ops::FsmapKey { device: u32::MAX, flags: u32::MAX,
            physical: u64::MAX, owner: u64::MAX, offset: u64::MAX,
            length: u64::MAX }, ..Default::default() };
    let mut records = Vec::new();
    let summary = crate::rootfs::fsmap::getfsmap_mount(
        &mount, DATA_DEV, &request, &mut |record| { records.push(record); Ok(true) })
        .expect("getfsmap with external journal");
    assert!(summary.complete);
    assert!(records.windows(2).all(|pair| pair[0].device <= pair[1].device));
    let log_owner = (u64::from(b'X') << 32) | 2;
    let log = records.iter().find(|record| record.owner == log_owner)
        .expect("external log record");
    assert_eq!(log.device, journal_dev);
    assert_eq!(log.physical, EXTERNAL_START as u64 * BS as u64);
    assert_eq!(log.length, u64::from(maxlen) * BS as u64);
    drop(mount);
    assert!(block::registry::unregister(NAME));
}
