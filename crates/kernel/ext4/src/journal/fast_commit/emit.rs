//! Conservative native fast-commit emission for existing-inode metadata.
//!
//! The running transaction remains the sole metadata owner. This module only
//! derives the logical inode records that can replace its full physical redo;
//! every ambiguous transaction falls back to the ordinary JBD2 emitter.

use alloc::vec::Vec;

use crate::jbd2::{JournalLogReader, StagedBlock};
use crate::journal::{JournalLog, PendingCheckpoint, map_journal_superblock_error};
use crate::{Mount, MountError};

use super::{HEAD, INODE, TAIL};

const MODE: core::ops::Range<usize> = 0..2;
const LINKS: core::ops::Range<usize> = 0x1a..0x1c;
const FLAGS: core::ops::Range<usize> = 0x20..0x24;
const BLOCK_MAP: core::ops::Range<usize> = 0x28..0x64;

struct InodeRecord {
    ino: u32,
    bytes: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String, vec, vec::Vec};
    use alloc::sync::Arc;
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    use sync::TaskList;

    use crate::jbd2::{JournalLogReader, JournalSuperblock};
    use crate::journal::JournalLog;
    use crate::Mount;

    fn image(tag: &str) -> Vec<u8> {
        let path = std::env::temp_dir().join(format!(
            "oxide-native-fast-{}-{tag}.img",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        std::fs::File::create_new(&path).unwrap().set_len(32 << 20).unwrap();
        let output = std::process::Command::new("mke2fs")
            .args(["-q", "-F", "-t", "ext4", "-b", "1024", "-O",
                "fast_commit,^orphan_file", "-E", "lazy_itable_init=0"])
            .arg(&path).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        bytes
    }

    fn seed_disk(image: &[u8]) -> Arc<MemDisk<TaskList>> {
        const SECTOR: u32 = 512;
        let blocks = image.len() as u64 / u64::from(SECTOR);
        let disk = MemDisk::new(SECTOR, blocks);
        disk.submit_sync(&mut BlockRequest {
            op: BlockOp::Write, start_block: 0, len_blocks: blocks as u32,
            buffer: image.to_vec(), ..Default::default()
        }).unwrap();
        disk
    }

    fn snapshot(disk: &Arc<MemDisk<TaskList>>) -> Vec<u8> {
        let blocks = disk.capacity_blocks();
        let mut request = BlockRequest::new_read(0, blocks as u32, disk.block_size());
        disk.submit_sync(&mut request).unwrap();
        request.buffer
    }

    #[test]
    fn existing_inode_growth_uses_fast_tail_and_replays_before_checkpoint() {
        let disk = seed_disk(&image("growth"));
        let mount = Mount::open(disk.clone()).unwrap();
        mount.mark_state_dirty().unwrap();
        let ino = mount.create_file(2, b"fast-inode", 0o600, 0, 0).unwrap();
        mount.write_at(ino, 0, &[0x61; 1024]).unwrap();
        mount.commit_batch().unwrap();

        mount.begin_batch();
        mount.truncate_inode(ino, 8192).unwrap();
        mount.commit_batch_background().unwrap();
        let log = JournalLog::build(&mount).unwrap();
        let header = JournalSuperblock::parse(&log.read_journal_block(0).unwrap()).unwrap();
        assert!(header.needs_recovery());
        let first = header.fast_log().next().unwrap();
        assert_eq!(u16::from_le_bytes(log.read_journal_block(first).unwrap()[..2].try_into().unwrap()), super::HEAD);

        let crashed = seed_disk(&snapshot(&disk));
        let reopened = Mount::open(crashed.clone()).unwrap();
        assert_eq!(reopened.read_inode(ino).unwrap().size, 8192);
        assert_eq!(reopened.read_file_block(&reopened.read_inode(ino).unwrap(), 0).unwrap(), vec![0x61; 1024]);
        reopened.mark_state_clean().unwrap();
        let path = std::env::temp_dir().join(format!("oxide-native-fast-check-{}.img", std::process::id()));
        std::fs::write(&path, snapshot(&crashed)).unwrap();
        let check = std::process::Command::new("e2fsck").arg("-fn").arg(&path).output().unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stdout));
    }

    #[test]
    fn namespace_and_allocation_transaction_falls_back_to_full_redo() {
        let disk = seed_disk(&image("fallback"));
        let mount = Mount::open(disk).unwrap();
        mount.mark_state_dirty().unwrap();
        mount.begin_batch();
        let ino = mount.create_file(2, b"full-fallback", 0o600, 0, 0).unwrap();
        mount.write_at(ino, 0, &[0x72; 1024]).unwrap();
        mount.commit_batch_background().unwrap();
        let log = JournalLog::build(&mount).unwrap();
        let header = JournalSuperblock::parse(&log.read_journal_block(0).unwrap()).unwrap();
        assert!(header.needs_recovery());
        let full = log.read_journal_block(header.start).unwrap();
        assert_eq!(crate::jbd2::BlockHeader::parse(&full).unwrap().block_type,
            crate::jbd2::BlockType::Descriptor);
        let fast = log.read_journal_block(header.fast_log().next().unwrap()).unwrap();
        assert_ne!(u16::from_le_bytes(fast[..2].try_into().unwrap()), super::HEAD);
    }
}

fn append_record(out: &mut Vec<u8>, tag: u16, payload: &[u8]) -> Option<()> {
    let len = u16::try_from(payload.len()).ok()?;
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Some(())
}

fn inode_records(mount: &Mount, staged: &[StagedBlock]) -> Result<Option<Vec<InodeRecord>>, MountError> {
    let bs = u64::from(mount.sb.block_size);
    let inode_size = u64::from(mount.sb.inode_size);
    if inode_size == 0 || inode_size > bs || bs % inode_size != 0 { return Ok(None); }
    let mut records = Vec::new();
    for block in staged {
        let mut location = None;
        for group in 0..mount.sb.group_count() {
            let descriptor = mount.group_desc(group)?;
            let bytes = u64::from(mount.sb.inodes_per_group) * inode_size;
            let blocks = bytes.div_ceil(bs);
            if (descriptor.inode_table..descriptor.inode_table + blocks).contains(&block.target_lba) {
                location = Some((group, descriptor.inode_table));
                break;
            }
        }
        let Some((group, table)) = location else { return Ok(None); };
        let old = crate::mount::read_byte_range_pub(&*mount.dev, block.target_lba * bs, bs as usize)?;
        let first_byte = (block.target_lba - table) * bs;
        for offset in (0..bs).step_by(inode_size as usize) {
            let start = offset as usize;
            let end = start + inode_size as usize;
            let before = &old[start..end];
            let after = &block.data[start..end];
            if before == after { continue; }
            let index = (first_byte + offset) / inode_size;
            if index >= u64::from(mount.sb.inodes_per_group) { return Ok(None); }
            let ino = u64::from(group) * u64::from(mount.sb.inodes_per_group) + index + 1;
            let Ok(ino) = u32::try_from(ino) else { return Ok(None); };
            // New/deleted inodes, mapping changes, link changes and format
            // transitions need CREATE/LINK/UNLINK or range records. Leave them
            // to the full transaction until their semantic producers track
            // those records directly.
            if before[MODE.clone()] == [0, 0] || before[MODE.clone()] != after[MODE.clone()]
                || before[LINKS.clone()] == [0, 0] || before[LINKS.clone()] != after[LINKS.clone()]
                || before[FLAGS.clone()] != after[FLAGS.clone()]
                || before[BLOCK_MAP.clone()] != after[BLOCK_MAP.clone()]
            {
                return Ok(None);
            }
            records.push(InodeRecord { ino, bytes: after.to_vec() });
        }
    }
    if records.is_empty() { Ok(None) } else { Ok(Some(records)) }
}

fn encode(records: &[InodeRecord], tid: u32, block_size: usize) -> Option<Vec<u8>> {
    let mut block = Vec::new();
    let mut head = 0u32.to_le_bytes().to_vec();
    head.extend_from_slice(&tid.to_le_bytes());
    append_record(&mut block, HEAD, &head)?;
    for record in records {
        let mut payload = record.ino.to_le_bytes().to_vec();
        payload.extend_from_slice(&record.bytes);
        append_record(&mut block, INODE, &payload)?;
    }
    let checksum = crc::crc32c_update(0, &block);
    let mut tail_prefix = Vec::new();
    tail_prefix.extend_from_slice(&TAIL.to_le_bytes());
    tail_prefix.extend_from_slice(&8u16.to_le_bytes());
    tail_prefix.extend_from_slice(&tid.to_le_bytes());
    let checksum = crc::crc32c_update(checksum, &tail_prefix);
    tail_prefix.extend_from_slice(&checksum.to_le_bytes());
    block.extend_from_slice(&tail_prefix);
    if block.len() > block_size { return None; }
    block.resize(block_size, 0);
    Some(block)
}

impl Mount {
    /// Emit one eligible logical inode transaction into the reserved fast tail.
    /// `Ok(None)` is the normal full-commit fallback, never an error.
    pub(in crate::journal) fn try_fast_commit(&self, staged: &[StagedBlock])
        -> Result<Option<u32>, MountError>
    {
        if self.sb.feature_compat & crate::superblock::COMPAT_FAST_COMMIT == 0 || staged.is_empty() {
            return Ok(None);
        }
        {
            let state = self.state.lock();
            if !state.running_forgets.is_empty() || !state.pending_checkpoints.is_empty() {
                return Ok(None);
            }
        }
        let Some(records) = inode_records(self, staged)? else { return Ok(None); };
        let log = JournalLog::build(self)?;
        let mut header = log.read_journal_block(0).map_err(|_| MountError::BlockIo)?;
        let mut jsb = crate::jbd2::JournalSuperblock::parse(&header)
            .map_err(map_journal_superblock_error)?;
        self.journal_format.as_ref().ok_or(MountError::UnsupportedFeature)?.validate(&jsb)?;
        if jsb.needs_recovery() { return Ok(None); }
        self.journal_format.as_ref().unwrap().begin_recording(&mut jsb, &mut header)?;
        let tid = jsb.sequence;
        let fast = jsb.fast_log();
        let Some(first) = fast.clone().next() else { return Ok(None); };
        let Some(block) = encode(&records, tid, jsb.block_size as usize) else { return Ok(None); };

        if self.state.lock().data_flush_pending && self.behaviour().barrier {
            self.dev.flush().map_err(|_| MountError::BlockIo)?;
        }
        log.write_journal_block(first, &block)?;
        if self.behaviour().barrier { log.device().flush().map_err(|_| MountError::BlockIo)?; }
        header[0x18..0x1c].copy_from_slice(&tid.to_be_bytes());
        header[0x1c..0x20].copy_from_slice(&jsb.first.to_be_bytes());
        if !jsb.stamp_checksum(&mut header) { return Err(MountError::BadChecksum); }
        if self.behaviour().barrier { log.write_journal_block_durable(0, &header)?; }
        else { log.write_journal_block(0, &header)?; }

        let mut state = self.state.lock();
        state.commit_metadata_forgets();
        state.pin_checkpoint_metadata(staged);
        state.pending_checkpoints.push(PendingCheckpoint {
            staged: staged.iter().cloned().map(|block| (block.target_lba, block)).collect(),
            seq: tid,
            fast: true,
        });
        state.journal_used = 1;
        Ok(Some(tid))
    }
}
