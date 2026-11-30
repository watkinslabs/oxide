//! Unwritten initialization shares canonical buffer ownership with redo.
use alloc::vec;
use alloc::vec::Vec;
use crate::{DataMode, Mount, MountError};

impl Mount {
    /// Zero unexposed extents without logging their entire preallocation.
    /// Existing redo/checkpoint aliases retain journalled zero replacement;
    /// unaliased homes use bounded physical I/O with a commit dependency.
    /// Caller owns the inode mapping and an active journal handle.
    /// # C: O(blocks log cached metadata + zero bytes)
    pub(in crate::extent_rw) fn initialize_unwritten_blocks(&self, physical: u64, blocks: u32) -> Result<(), MountError> {
        if blocks == 0 { return Ok(()); }
        pmm::kassert!(self.current_handle(), "unwritten initialization requires a journal handle");
        self.check_inode_blocks(physical, u64::from(blocks))?;
        let bs = self.sb.block_size as usize;
        let cluster = (crate::extent_rw::DATA_WRITE_CLUSTER_BYTES / bs).max(1);
        let zero = vec![0; (blocks as usize).min(cluster) * bs];
        let mut done = 0;
        while done < blocks {
            let count = ((blocks - done) as usize).min(cluster);
            let first = physical + u64::from(done);
            let writers = self.metadata_write_guards(first, count as u64);
            let aliases: Vec<_> = {
                let state = self.state.lock();
                (first..first + count as u64).map(|lba| state.metadata_pinned(lba)).collect()
            };
            let result: Result<(), MountError> = (|| {
                let mut at = 0;
                while at < count {
                    let journalled = aliases[at];
                    let mut end = at + 1;
                    while end < count && aliases[end] == journalled { end += 1; }
                    let mode = if journalled { DataMode::Journal } else { DataMode::Writeback };
                    self.write_data_byte_range(mode, (first + at as u64) * bs as u64, &zero[..(end - at) * bs])?;
                    if !journalled && self.has_data_journal() { self.state.lock().initialization_pending = true; }
                    at = end;
                }
                Ok(())
            })();
            drop(writers);
            // Direct initialization owns no cache image. Retire its transient
            // writer entries after releasing the leases, including I/O errors.
            // Redo/checkpoint aliases remain pinned by their canonical owner.
            {
                let mut state = self.state.lock();
                for lba in first..first + count as u64 { state.remove_clean_metadata(lba); }
            }
            result?;
            done += count as u32;
        }
        Ok(())
    }
}
