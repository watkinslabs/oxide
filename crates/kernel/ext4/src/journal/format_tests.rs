use super::*;

fn input() -> (JournalSuperblock, alloc::vec::Vec<u8>) {
    let bytes = include_bytes!("../../tests/mini-j.img")[32 * 1024..33 * 1024].to_vec();
    (JournalSuperblock::parse(&bytes).unwrap(), bytes)
}

fn filesystem(metadata: bool) -> crate::Superblock {
    let mut sb = crate::Superblock::parse(&include_bytes!("../../tests/mini-j.img")[1024..2048]).unwrap();
    if metadata { sb.feature_ro_compat |= crate::superblock::RO_COMPAT_METADATA_CSUM; }
    else { sb.feature_ro_compat &= !crate::superblock::RO_COMPAT_METADATA_CSUM; }
    sb
}

#[test]
fn mounted_format_resolves_first_request_and_configures_idempotently() {
    for metadata in [false, true] {
        for requested in [None, Some(false), Some(true)] {
            for asynchronous in [false, true] {
                let (mut header, mut bytes) = input();
                let options = Ext4Behaviour { journal_checksum: requested,
                    journal_async_commit: asynchronous, ..Default::default() };
                let format = JournalFormat::resolve(&header, &bytes, options, &filesystem(metadata)).unwrap();
                let enabled = requested.unwrap_or(metadata) || asynchronous;
                let expected = if !enabled { ChecksumMode::None }
                    else if metadata { ChecksumMode::V3 } else { ChecksumMode::V1 };
                let other = header.feature_incompat & !JBD2_INCOMPAT_ASYNC_COMMIT;
                format.configure(&mut header, &mut bytes).unwrap();
                assert_eq!(header.checksum_mode(), expected);
                assert_eq!(header.feature_incompat & JBD2_INCOMPAT_ASYNC_COMMIT != 0, asynchronous);
                assert_eq!(header.feature_incompat & crate::jbd2::superblock::JBD2_INCOMPAT_REVOKE,
                    other & crate::jbd2::superblock::JBD2_INCOMPAT_REVOKE);
                format.validate(&header).unwrap();
                let written = bytes.clone();
                assert!(!format.configure(&mut header, &mut bytes).unwrap());
                assert_eq!(bytes, written);
                assert_eq!(JournalSuperblock::parse(&bytes).unwrap(), header);
            }
        }
    }
}

#[test]
fn mounted_format_refuses_geometry_or_format_drift() {
    let (mut header, mut bytes) = input();
    let format = JournalFormat::resolve(&header, &bytes, Default::default(), &filesystem(false)).unwrap();
    format.configure(&mut header, &mut bytes).unwrap();
    for field in 0..6 {
        let mut changed = header;
        match field {
            0 => changed.block_size *= 2,
            1 => changed.first += 1,
            2 => changed.maxlen += 1,
            3 => changed.fc_blocks += 1,
            4 => changed.feature_incompat ^= JBD2_INCOMPAT_64BIT,
            _ => changed.feature_incompat ^= JBD2_INCOMPAT_ASYNC_COMMIT,
        }
        assert!(format.validate(&changed).is_err());
        if field < 4 {
            let mut output = bytes.clone();
            assert!(format.configure(&mut changed, &mut output).is_err());
            assert_eq!(output, bytes);
        }
    }
}

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use block::{BlockDevice, BlockRequest, MemDisk};
use sync::{Spinlock, TaskList};

struct FlushDisk {
    inner: Arc<MemDisk<TaskList>>,
    fail: AtomicBool,
    durable_header: Spinlock<alloc::vec::Vec<u8>, TaskList>,
}
impl FlushDisk {
    fn new() -> Arc<Self> {
        let bytes = include_bytes!("../../tests/mini-j.img");
        let inner = MemDisk::<TaskList>::new(512, bytes.len() as u64 / 512);
        inner.submit_sync(&mut BlockRequest::new_write(0, bytes.len() as u32 / 512, bytes.to_vec())).unwrap();
        Arc::new(Self { inner, fail: AtomicBool::new(false),
            durable_header: Spinlock::new(bytes[32 * 1024..33 * 1024].to_vec()) })
    }
    fn current_header(&self) -> alloc::vec::Vec<u8> {
        let mut read = BlockRequest::new_read(64, 2, 512);
        self.inner.submit_sync(&mut read).unwrap(); read.buffer
    }
}
impl BlockDevice for FlushDisk {
    fn block_size(&self) -> u32 { 512 }
    fn capacity_blocks(&self) -> u64 { self.inner.capacity_blocks() }
    fn submit_sync(&self, request: &mut BlockRequest) -> block::KResult<()> { self.inner.submit_sync(request) }
    fn flush(&self) -> block::KResult<()> {
        if self.fail.swap(false, Ordering::AcqRel) { return Err(block::BlockError::Eio); }
        *self.durable_header.lock() = self.current_header(); Ok(())
    }
}

#[test]
fn first_readonly_orphan_cleanup_negotiates_before_recovery_mutations() {
    let disk = FlushDisk::new();
    let original = crate::Mount::open(disk.clone()).unwrap();
    let ino = original.create_file(2, b"pending-orphan", 0o644, 0, 0).unwrap();
    original.write_at(ino, 0, &[0x71]).unwrap();
    assert!(original.unlink(2, b"pending-orphan").unwrap().orphaned());
    assert_ne!(original.read_sb_last_orphan().unwrap(), 0);
    let mut snapshot = BlockRequest::new_read(0, disk.capacity_blocks() as u32, 512);
    disk.submit_sync(&mut snapshot).unwrap();
    let recovered_disk = MemDisk::<TaskList>::new(512, disk.capacity_blocks());
    recovered_disk.submit_sync(&mut BlockRequest::new_write(0, disk.capacity_blocks() as u32, snapshot.buffer)).unwrap();
    let mut options = crate::mount_opts::parse_data("data=writeback,journal_checksum", Default::default()).unwrap();
    let recovered = crate::Mount::open_with_options(recovered_disk, false, &mut options, true).unwrap();
    recovered.finish_orphan_recovery(true).unwrap();
    assert_eq!(recovered.read_sb_last_orphan().unwrap(), 0);
    recovered.admit_writable_remount(false).unwrap();
    recovered.configure_journal_format().unwrap();
}

#[test]
fn configuration_retry_repeats_failed_durability_even_when_header_matches() {
    let disk = FlushDisk::new();
    let mut options = crate::mount_opts::parse_data("data=writeback,journal_checksum", Default::default()).unwrap();
    let mounted = crate::Mount::open_with_options(disk.clone(), false, &mut options, true).unwrap();
    let before = disk.current_header();
    assert_eq!(*disk.durable_header.lock(), before);
    mounted.admit_writable_remount(false).unwrap();
    disk.fail.store(true, Ordering::Release);
    assert_eq!(mounted.configure_journal_format(), Err(MountError::BlockIo));
    let pending = disk.current_header();
    assert_ne!(pending, before);
    assert_eq!(*disk.durable_header.lock(), before, "failed flush cannot establish header durability");
    mounted.admit_writable_remount(false).unwrap();
    mounted.configure_journal_format().unwrap();
    assert_eq!(*disk.durable_header.lock(), pending, "matching volatile bytes still require the failed flush");
}

#[test]
fn first_mount_enables_filesystem_width_and_preserves_existing_journal_width() {
    for fs64 in [false, true] {
        for journal64 in [false, true] {
            let mut sb = filesystem(false);
            if fs64 { sb.feature_incompat |= crate::superblock::INCOMPAT_64BIT; }
            else { sb.feature_incompat &= !crate::superblock::INCOMPAT_64BIT; }
            let (mut header, mut bytes) = input();
            if journal64 { header.feature_incompat |= JBD2_INCOMPAT_64BIT; }
            else { header.feature_incompat &= !JBD2_INCOMPAT_64BIT; }
            bytes[FEATURE_INCOMPAT_OFFSET..FEATURE_INCOMPAT_OFFSET + 4].copy_from_slice(&header.feature_incompat.to_be_bytes());
            let format = JournalFormat::resolve(&header, &bytes, Default::default(), &sb).unwrap();
            format.configure(&mut header, &mut bytes).unwrap();
            assert_eq!(header.feature_incompat & JBD2_INCOMPAT_64BIT != 0, fs64 || journal64);
            format.validate(&JournalSuperblock::parse(&bytes).unwrap()).unwrap();
            assert!(!format.configure(&mut header, &mut bytes).unwrap());
        }
    }
}

#[test]
fn mounted_footprint_matches_real_record_stream_at_descriptor_and_revoke_boundaries() {
    use crate::jbd2::{emit::{self, descriptor_capacity_for, revoke_capacity_for}, StagedBlock};
    for wide in [false, true] {
        for metadata_csum in [false, true] {
            for checksum in [false, true] {
                let mut sb = filesystem(metadata_csum);
                if wide { sb.feature_incompat |= crate::superblock::INCOMPAT_64BIT; }
                else { sb.feature_incompat &= !crate::superblock::INCOMPAT_64BIT; }
                let (mut header, mut bytes) = input();
                header.feature_incompat &= !JBD2_INCOMPAT_64BIT;
                let options = Ext4Behaviour { journal_checksum: Some(checksum), ..Default::default() };
                let format = JournalFormat::resolve(&header, &bytes, options, &sb).unwrap();
                format.configure(&mut header, &mut bytes).unwrap();
                let cap = descriptor_capacity_for(format.block_size as usize, format.bit64, format.checksum);
                let rcap = revoke_capacity_for(format.block_size as usize, format.bit64, format.checksum);
                assert_eq!(format.transaction_blocks(0, 0).unwrap(), 0);
                assert!(format.transaction_blocks(usize::MAX, 0).is_err());
                for metadata in [0, 1, cap, cap + 1] {
                    for revokes in [0, 1, rcap, rcap + 1] {
                        if metadata == 0 && revokes == 0 { continue; }
                        let staged: alloc::vec::Vec<_> = (0..metadata).map(|n| StagedBlock {
                            target_lba: n as u64, data: alloc::vec![0x71; format.block_size as usize] }).collect();
                        let revoked: alloc::vec::Vec<_> = (0..revokes as u64).collect();
                        let mut emitted = 0;
                        emit::emit_transaction_with_revokes_split(1, &staged, &revoked,
                            format.block_size as usize, format.bit64, &header.uuid, format.checksum,
                            |_, _| { emitted += 1; Ok::<_, ()>(()) }).unwrap();
                        assert_eq!(format.transaction_blocks(metadata, revokes).unwrap(), emitted);
                    }
                }
            }
        }
    }
}
