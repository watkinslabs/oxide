//! Canonical internal-or-external journal mapping and block I/O.
use alloc::sync::Arc;
use alloc::vec::Vec;
use block::BlockDevice;
use crate::jbd2::{JournalLogReader, ReplayError};
use crate::mount::{Mount, MountError, read_byte_range_pub};

enum JournalMap {
    Extents(Vec<(u32, u64, u32)>),
    Linear { start: u64, len: u64 },
}

/// One resolved JBD2 log view. The device and mapping are selected together,
/// so no caller can accidentally address an external journal through `s_bdev`.
pub struct JournalLog<'m> {
    pub(super) mount: &'m Mount,
    dev: Arc<dyn BlockDevice>,
    map: JournalMap,
}

impl<'m> JournalLog<'m> {
    pub(super) fn build(mount: &'m Mount) -> Result<Self, MountError> {
        let dev = mount.journal_backing.device(&mount.dev).ok_or(MountError::NotFound)?;
        let map = match &mount.journal_backing {
            crate::mount::JournalBacking::None => return Err(MountError::NotFound),
            crate::mount::JournalBacking::Internal => {
                let inode = mount.read_inode(mount.sb.journal_inum)?;
                let mut ext = mount.collect_inode_phys_extents(&inode)?
                    .into_iter().map(|run| (run.logical, run.phys, run.len)).collect::<Vec<_>>();
                ext.sort_unstable_by_key(|&(lb, _, _)| lb);
                JournalMap::Extents(ext)
            }
            crate::mount::JournalBacking::External { start, len, .. } =>
                JournalMap::Linear { start: *start, len: *len },
        };
        Ok(Self { mount, dev, map })
    }

    pub(super) fn map(&self, jblk: u32) -> Option<u64> {
        match &self.map {
            JournalMap::Extents(extents) => {
                let n = extents.partition_point(|&(lb, _, _)| lb <= jblk);
                let &(lb, lba, len) = extents.get(n.checked_sub(1)?)?;
                let off = jblk - lb;
                (off < len).then(|| lba + u64::from(off))
            }
            JournalMap::Linear { start, len } =>
                (u64::from(jblk) < *len).then(|| start + u64::from(jblk)),
        }
    }

    pub(super) fn device(&self) -> &dyn BlockDevice { &*self.dev }

    pub(super) fn write_journal_block(&self, jblk: u32, data: &[u8]) -> Result<(), MountError> {
        let lba = self.map(jblk).ok_or(MountError::NotFound)?;
        let bs = self.mount.sb.block_size as u64;
        // Journal traffic carries the mount's `journal_ioprio=`: it is the only
        // way the option reaches the queue that orders these writes against
        // everything else the device has in flight.
        self.mount.write_journal_byte_range(&*self.dev, lba * bs, data)
    }

    pub(super) fn write_journal_block_durable(&self, jblk: u32, data: &[u8]) -> Result<(), MountError> {
        let lba = self.map(jblk).ok_or(MountError::NotFound)?;
        let bs = self.mount.sb.block_size as u64;
        crate::mount::write_durable_block(
            &*self.dev, lba * bs, data, self.mount.journal_request_ioprio(),
        )
    }
}

impl<'m> JournalLogReader for JournalLog<'m> {
    fn read_journal_block(&self, jblk: u32) -> Result<Vec<u8>, ReplayError> {
        let lba = self.map(jblk).ok_or(ReplayError::BlockIo)?;
        let bs = self.mount.sb.block_size as u64;
        read_byte_range_pub(&*self.dev, lba * bs, self.mount.sb.block_size as usize)
            .map_err(|_| ReplayError::BlockIo)
    }
}
