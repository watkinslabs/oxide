//! Replay only committed journal transactions, honoring later committed revokes.

extern crate alloc;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use block::{BlockDevice, BlockRequest};

use super::block_header::{BlockHeader, BlockType, JBD2_MAGIC};
use super::checksum::{self, ChecksumMode};
use super::descriptor::{DescriptorIter, DescriptorTag, TAG_FLAG_ESCAPE, TAG_FLAG_LAST};
use super::superblock::{JournalSuperblock, JBD2_INCOMPAT_64BIT};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ReplayError {
    BlockIo,
    Corrupt,
    BadChecksum,
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ReplayStats {
    pub txns_replayed:  u32,
    pub blocks_applied: u32,
    pub revokes:        u32,
}

/// Trait the journal uses to map "journal block index" → physical
/// device LBA. The ext4 mount supplies this via its journal
/// inode's extent walk.
pub trait JournalLogReader {
    /// Read `len` bytes starting at journal-block index `jblk`.
    /// `len` is always exactly `journal_sb.block_size`.
    fn read_journal_block(&self, jblk: u32) -> Result<Vec<u8>, ReplayError>;
}

/// Run the JBD2 replay against `journal` (logical reader) +
/// `target` (the fs block device the journal recovers to).
/// Scan the committed prefix, collect its revocations, then stream its data home.
/// # C: O(journal_size / block_size) I/O
pub fn replay<J: JournalLogReader>(
    journal:           &J,
    target:            &dyn BlockDevice,
    sb:                &JournalSuperblock,
) -> Result<ReplayStats, ReplayError> {
    let end = scan(journal, sb)?;
    replay_scanned(journal, target, sb, end)
}

/// The uncommitted transaction ID and its first log block. A partial
/// descriptor or revoke does not move this boundary past the last commit.
pub(crate) fn scan(journal: &impl JournalLogReader, sb: &JournalSuperblock) -> Result<(u32, u32), ReplayError> {
    let mut tail = sb.start;
    if !sb.needs_recovery() { return Ok((sb.sequence, tail)); }
    let end = walk_log(journal, sb, None, |rec| {
        if rec.header.block_type == BlockType::Commit {
            tail = wrap_advance(rec.pos, 1, sb.first, sb.full_log_end());
        }
        Ok(())
    })?;
    Ok((end, tail))
}

pub(crate) fn replay_scanned(journal: &impl JournalLogReader, target: &dyn BlockDevice,
    sb: &JournalSuperblock, (end, _): (u32, u32)) -> Result<ReplayStats, ReplayError> {
    let mut stats = ReplayStats::default();
    if !sb.needs_recovery() { return Ok(stats); }
    let mut revokes = BTreeMap::new();
    walk_log(journal, sb, Some(end), |record| {
        if record.header.block_type == BlockType::Revoke {
            stats.revokes += collect_revokes(&record, sb, &mut revokes)?;
        }
        Ok(())
    })?;
    walk_log(journal, sb, Some(end), |record| {
        if record.header.block_type == BlockType::Descriptor {
            let mut pos = record.pos;
            for tag in record.tags {
                pos = wrap_advance(pos, 1, sb.first, sb.full_log_end());
                if revokes.get(&tag.blocknr).is_some_and(|&seq| !tid_gt(record.header.sequence, seq)) {
                    continue;
                }
                let mut data = journal.read_journal_block(pos)?;
                if data.len() != sb.block_size as usize { return Err(ReplayError::Corrupt); }
                let mode = sb.checksum_mode();
                if mode.has_block_checksums() {
                    let sum = checksum::data_checksum(record.seed, record.header.sequence, &data);
                    let expected = if mode == ChecksumMode::V2 { sum & 0xffff } else { sum };
                    if expected != tag.checksum { return Err(ReplayError::BadChecksum); }
                }
                if tag.flags & TAG_FLAG_ESCAPE != 0 {
                    data[..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
                }
                let offset = tag.blocknr.checked_mul(u64::from(sb.block_size)).ok_or(ReplayError::Corrupt)?;
                write_target(target, offset, &data)?;
                stats.blocks_applied += 1;
            }
        }
        Ok(())
    })?;
    stats.txns_replayed = end.wrapping_sub(sb.sequence);
    Ok(stats)
}

struct Record<'a> {
    pos: u32,
    header: BlockHeader,
    bytes: &'a [u8],
    tags: &'a [DescriptorTag],
    seed: u32,
}

/// The scan determines the exclusive committed transaction ID. Bounded walks
/// require every previously scanned record, including across sequence rollover.
fn walk_log<J: JournalLogReader>(journal: &J, sb: &JournalSuperblock, end: Option<u32>,
    mut visit: impl FnMut(Record<'_>) -> Result<(), ReplayError>) -> Result<u32, ReplayError> {
    let mut pos = sb.start;
    let mut seq = sb.sequence;
    if sb.first == 0 || pos < sb.first || pos >= sb.full_log_end() { return Err(ReplayError::Corrupt); }
    let mut remaining = sb.full_log_end() - sb.first;
    let seed = checksum::checksum_seed(&sb.uuid);
    let mode = sb.checksum_mode();
    let mut transaction_sum = u32::MAX;
    while remaining != 0 && end != Some(seq) {
        let bytes = journal.read_journal_block(pos)?;
        if bytes.len() != sb.block_size as usize { return Err(ReplayError::Corrupt); }
        let header = match BlockHeader::parse(&bytes) {
            Ok(h) if h.sequence == seq && matches!(h.block_type,
                BlockType::Descriptor | BlockType::Commit | BlockType::Revoke) => h,
            _ => break,
        };
        let tags = if header.block_type == BlockType::Descriptor {
            descriptor_tags(&bytes, sb.feature_incompat & JBD2_INCOMPAT_64BIT != 0, mode, seed)?
        } else { Vec::new() };
        let count = 1 + tags.len() as u32;
        if count > remaining { return Err(ReplayError::Corrupt); }
        if end.is_none() {
            if header.block_type == BlockType::Descriptor && mode == ChecksumMode::V1 {
                transaction_sum = checksum::transaction_checksum_update(transaction_sum, &bytes);
                let mut data_pos = pos;
                for _ in &tags {
                    data_pos = wrap_advance(data_pos, 1, sb.first, sb.full_log_end());
                    let data = journal.read_journal_block(data_pos)?;
                    transaction_sum = checksum::transaction_checksum_update(transaction_sum, &data);
                }
            } else if header.block_type == BlockType::Commit {
                if !verify_commit(&bytes, mode, seed, transaction_sum) { return Err(ReplayError::BadChecksum); }
                transaction_sum = u32::MAX;
            }
        }
        if header.block_type == BlockType::Commit { seq = seq.wrapping_add(1); }
        visit(Record { pos, header, bytes: &bytes, tags: &tags, seed })?;
        pos = wrap_advance(pos, count, sb.first, sb.full_log_end());
        remaining -= count;
    }
    if end.is_some_and(|expected| expected != seq) { return Err(ReplayError::Corrupt); }
    Ok(seq)
}

fn collect_revokes(record: &Record<'_>, sb: &JournalSuperblock,
    revokes: &mut BTreeMap<u64, u32>) -> Result<u32, ReplayError> {
    let block = record.bytes;
    let tail = if sb.checksum_mode().has_block_checksums() {
        if !verify_block_tail(block, record.seed) { return Err(ReplayError::BadChecksum); }
        checksum::BLOCK_TAIL_BYTES
    } else { 0 };
    let count = u32::from_be_bytes(block.get(12..16).ok_or(ReplayError::Corrupt)?.try_into().unwrap()) as usize;
    if count > block.len() - tail { return Err(ReplayError::Corrupt); }
    let payload = block.get(16..count).ok_or(ReplayError::Corrupt)?;
    let stride = if sb.feature_incompat & JBD2_INCOMPAT_64BIT != 0 { 8 } else { 4 };
    if payload.len() % stride != 0 { return Err(ReplayError::Corrupt); }
    for entry in payload.chunks_exact(stride) {
        let bn = if stride == 8 { u64::from_be_bytes(entry.try_into().unwrap()) }
            else { u64::from(u32::from_be_bytes(entry.try_into().unwrap())) };
        revokes.insert(bn, record.header.sequence);
    }
    Ok((payload.len() / stride) as u32)
}

fn descriptor_tags(
    block: &[u8],
    bit64: bool,
    checksum_mode: ChecksumMode,
    checksum_seed: u32,
) -> Result<Vec<DescriptorTag>, ReplayError> {
    let tail = if checksum_mode.has_block_checksums() {
        if !verify_block_tail(block, checksum_seed) { return Err(ReplayError::BadChecksum); }
        checksum::BLOCK_TAIL_BYTES
    } else { 0 };
    if block.len() < 12 + tail { return Err(ReplayError::Corrupt); }
    let tags: Vec<_> = DescriptorIter::with_checksum(
        &block[12..block.len() - tail], bit64, checksum_mode,
    ).map(|entry| entry.tag).collect();
    if tags.is_empty() || tags.last().map_or(true, |tag| tag.flags & TAG_FLAG_LAST == 0) {
        return Err(ReplayError::Corrupt);
    }
    Ok(tags)
}

fn verify_block_tail(block: &[u8], checksum_seed: u32) -> bool {
    block.len() >= checksum::BLOCK_TAIL_BYTES
        && checksum::verify_zeroed_word(
            checksum_seed, block, block.len() - checksum::BLOCK_TAIL_BYTES,
        )
}

fn verify_commit(
    block: &[u8],
    checksum_mode: ChecksumMode,
    checksum_seed: u32,
    transaction_checksum: u32,
) -> bool {
    if block.len() < checksum::COMMIT_CHECKSUM_OFFSET + 4 { return false; }
    let provided = u32::from_be_bytes([
        block[checksum::COMMIT_CHECKSUM_OFFSET],
        block[checksum::COMMIT_CHECKSUM_OFFSET + 1],
        block[checksum::COMMIT_CHECKSUM_OFFSET + 2],
        block[checksum::COMMIT_CHECKSUM_OFFSET + 3],
    ]);
    match checksum_mode {
        ChecksumMode::None => true,
        ChecksumMode::V1 => {
            (block[12] == checksum::JBD2_CRC32_CHKSUM
                && block[13] == checksum::JBD2_CRC32_CHKSUM_SIZE
                && provided == transaction_checksum)
                || (block[12] == 0 && block[13] == 0 && provided == 0)
        }
        ChecksumMode::V2 | ChecksumMode::V3 => checksum::verify_zeroed_word(
            checksum_seed, block, checksum::COMMIT_CHECKSUM_OFFSET,
        ),
    }
}

fn wrap_advance(cur: u32, delta: u32, first: u32, maxlen: u32) -> u32 {
    let first = core::cmp::max(first, 1);
    let range = maxlen.saturating_sub(first) as u64;
    if range == 0 { return cur; }
    let off = cur.saturating_sub(first) as u64;
    first + ((off + delta as u64) % range) as u32
}

fn tid_gt(x: u32, y: u32) -> bool { (x.wrapping_sub(y) as i32) > 0 }

fn write_target(target: &dyn BlockDevice, byte_off: u64, data: &[u8]) -> Result<(), ReplayError> {
    let bs = target.block_size() as u64;
    if byte_off % bs != 0 || data.len() as u64 % bs != 0 {
        return Err(ReplayError::Corrupt);
    }
    let start = byte_off / bs;
    let n = (data.len() as u64 / bs) as u32;
    let mut req = BlockRequest::new_write(start, n, data.to_vec());
    target.submit_sync(&mut req).map_err(|_| ReplayError::BlockIo)
}

#[cfg(test)]
mod tests;
