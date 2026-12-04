//! Ext4 logical journal records, delimited by transaction ID and checksummed tails.

mod apply;
mod emit;

use crate::jbd2::{JournalLogReader, JournalSuperblock, ReplayError};
use crate::MountError;

const ADD: u16 = 1;
const DEL: u16 = 2;
const CREATE: u16 = 3;
const LINK: u16 = 4;
const UNLINK: u16 = 5;
const INODE: u16 = 6;
const PAD: u16 = 7;
const TAIL: u16 = 8;
const HEAD: u16 = 9;
const TL: usize = 4;

pub(super) enum Record<'a> {
    Range { ino: u32, logical: u32, phys: u64, count: u32, unwritten: bool },
    RemoveRange { ino: u32, logical: u32, count: u32 },
    Name { op: NameOp, parent: u32, ino: u32, name: &'a [u8] },
    Inode { ino: u32, bytes: &'a [u8] },
    Padding,
    Head { features: u32, tid: u32 },
    Tail { tid: u32, checksum: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NameOp { Create, Link, Unlink }

fn u32_at(data: &[u8], off: usize) -> u32 { u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) }
fn u16_at(data: &[u8], off: usize) -> u16 { u16::from_le_bytes(data[off..off + 2].try_into().unwrap()) }

fn decode(data: &[u8], inode_size: u16) -> Result<(Record<'_>, &[u8]), MountError> {
    let len = usize::from(u16_at(data, 2));
    let raw = data.get(..TL + len).ok_or(MountError::BadBlock)?;
    let v = &raw[TL..];
    let tag = u16_at(raw, 0);
    let record = match tag {
        ADD if len == 16 => {
            let encoded = u16_at(v, 8);
            let unwritten = encoded > 0x8000;
            let count = u32::from(if unwritten { encoded - 0x8000 } else { encoded });
            Record::Range { ino: u32_at(v, 0), logical: u32_at(v, 4),
                phys: (u64::from(u16_at(v, 10)) << 32) | u64::from(u32_at(v, 12)), count, unwritten }
        }
        DEL if len == 12 => Record::RemoveRange { ino: u32_at(v, 0), logical: u32_at(v, 4), count: u32_at(v, 8) },
        CREATE | LINK | UNLINK if (9..=8 + crate::superblock::EXT4_NAME_LEN as usize).contains(&len) => {
            let op = match tag { CREATE => NameOp::Create, LINK => NameOp::Link, _ => NameOp::Unlink };
            Record::Name { op, parent: u32_at(v, 0), ino: u32_at(v, 4), name: &v[8..] }
        }
        INODE if (4 + 128..=4 + usize::from(inode_size)).contains(&len) => Record::Inode { ino: u32_at(v, 0), bytes: &v[4..] },
        PAD => Record::Padding,
        HEAD if len == 8 => Record::Head { features: u32_at(v, 0), tid: u32_at(v, 4) },
        TAIL if len >= 8 => Record::Tail { tid: u32_at(v, 0), checksum: u32_at(v, 4) },
        _ => return Err(MountError::BadBlock),
    };
    Ok((record, raw))
}

fn block(journal: &impl JournalLogReader, pos: u32, size: u32) -> Result<alloc::vec::Vec<u8>, MountError> {
    let bytes = journal.read_journal_block(pos).map_err(|e| match e {
        ReplayError::BlockIo => MountError::BlockIo, ReplayError::Corrupt => MountError::BadBlock,
        ReplayError::BadChecksum => MountError::BadChecksum,
    })?;
    if bytes.len() != size as usize { return Err(MountError::BlockIo); }
    Ok(bytes)
}

#[derive(Default, Debug, Eq, PartialEq)]
pub(super) struct Committed {
    /// End offset of the last validated tail, expressed as its block and next byte.
    end: Option<(u32, usize)>,
}

pub(super) fn scan(journal: &impl JournalLogReader, sb: &JournalSuperblock, tid: u32,
                   inode_size: u16) -> Result<Committed, MountError> {
    let mut committed = Committed::default();
    let mut sum = 0;
    let range = sb.fast_log();
    for pos in range.clone() {
        let bytes = block(journal, pos, sb.block_size)?;
        if pos == range.start && u16_at(&bytes, 0) != HEAD { return Ok(committed); }
        let mut off = 0;
        while bytes.len() - off >= TL {
            let (record, raw) = match decode(&bytes[off..], inode_size) {
                Ok(r) => r,
                Err(_) if committed.end.is_some() => return Ok(committed),
                Err(err) => return Err(err),
            };
            off += raw.len();
            match record {
                Record::Head { features, .. } if features != 0 => return Err(MountError::UnsupportedFeature),
                Record::Head { tid: other, .. } if other != tid => return Ok(committed),
                Record::Tail { tid: tail_tid, checksum } => {
                    if tid != tail_tid || crc::crc32c_update(sum, &raw[..TL + 4]) != checksum {
                        return if committed.end.is_some() { Ok(committed) } else { Err(MountError::BadChecksum) };
                    }
                    committed.end = Some((pos, off));
                    sum = 0;
                }
                _ => sum = crc::crc32c_update(sum, raw),
            }
        }
    }
    Ok(committed)
}

impl Committed {
    /// Decode only the records protected by the last successful tail.
    pub(super) fn walk(&self, journal: &impl JournalLogReader, sb: &JournalSuperblock,
                       inode_size: u16, mut apply: impl FnMut(Record<'_>) -> Result<(), MountError>) -> Result<(), MountError> {
        let Some((last, end)) = self.end else { return Ok(()); };
        for pos in sb.fast_log().start..=last {
            let bytes = block(journal, pos, sb.block_size)?;
            let limit = if pos == last { end } else { bytes.len() };
            let mut off = 0;
            while limit - off >= TL {
                let (record, raw) = decode(&bytes[off..limit], inode_size)?;
                off += raw.len();
                apply(record)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "fast_commit/tests/scan.rs"]
mod tests;
