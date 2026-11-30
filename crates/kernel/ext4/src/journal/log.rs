//! Internal journal inode mapping and block I/O.
use alloc::vec::Vec;
use crate::jbd2::{JournalLogReader, ReplayError};
use crate::mount::{Mount, MountError, read_byte_range_pub};
use crate::Inode;

/// Maps journal-block index → physical fs LBA via the journal
/// inode's extent tree. Holds the parsed extents in a Vec for
/// O(log N_extents) lookup per read.
pub struct ExtentLogReader<'m> {
    pub(super) mount: &'m Mount,
    /// (logical_block, physical_lba, len) triples, sorted by
    /// logical_block.
    extents: Vec<(u32, u64, u32)>,
}

impl<'m> ExtentLogReader<'m> {
    pub(super) fn build(mount: &'m Mount, jinode: &Inode) -> Result<Self, MountError> {
        let mut ext = mount.collect_inode_phys_extents(jinode)?
            .into_iter().map(|run| (run.logical, run.phys, run.len)).collect::<Vec<_>>();
        ext.sort_unstable_by_key(|&(lb, _, _)| lb);
        Ok(Self { mount, extents: ext })
    }

    pub(super) fn map(&self, jblk: u32) -> Option<u64> {
        let n = self.extents.partition_point(|&(lb, _, _)| lb <= jblk);
        let &(lb, lba, len) = self.extents.get(n.checked_sub(1)?)?;
        let off = jblk - lb;
        (off < len).then(|| lba + u64::from(off))
    }

    pub(super) fn write_journal_block(&self, jblk: u32, data: &[u8]) -> Result<(), MountError> {
        let lba = self.map(jblk).ok_or(MountError::NotFound)?;
        let bs = self.mount.sb.block_size as u64;
        // Journal traffic carries the mount's `journal_ioprio=`: it is the only
        // way the option reaches the queue that orders these writes against
        // everything else the device has in flight.
        self.mount.write_journal_byte_range(lba * bs, data)
    }

    pub(super) fn write_journal_block_durable(&self, jblk: u32, data: &[u8]) -> Result<(), MountError> {
        let lba = self.map(jblk).ok_or(MountError::NotFound)?;
        let bs = self.mount.sb.block_size as u64;
        crate::mount::write_durable_block(
            &*self.mount.dev, lba * bs, data, self.mount.journal_request_ioprio(),
        )
    }
}

impl<'m> JournalLogReader for ExtentLogReader<'m> {
    fn read_journal_block(&self, jblk: u32) -> Result<Vec<u8>, ReplayError> {
        let lba = self.map(jblk).ok_or(ReplayError::BlockIo)?;
        let bs = self.mount.sb.block_size as u64;
        read_byte_range_pub(&*self.mount.dev, lba * bs, self.mount.sb.block_size as usize)
            .map_err(|_| ReplayError::BlockIo)
    }
}
