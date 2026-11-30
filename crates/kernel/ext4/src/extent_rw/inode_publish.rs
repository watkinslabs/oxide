//! One inode/path publication owner; mapping changes patch fresh owned fields.
use alloc::vec::Vec;
use crate::{inode, Mount, MountError};
use crate::jbd2::StagedBlock;

impl Mount {
    pub(super) fn persist_inode_after_append(&self, ino: u32, raw: &mut Vec<u8>, _off: u64,
        root: &[u8; inode::I_BLOCK_LEN], size: u64, sectors: u64,
        path: Vec<StagedBlock>, retired_leaf: Option<u64>) -> Result<(), MountError>
    {
        let previous = inode::i_blocks(raw, &self.sb)?;
        raw[0x28..0x28 + inode::I_BLOCK_LEN].copy_from_slice(root);
        raw[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        raw[0x6c..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
        let result = inode::set_i_blocks(raw, &self.sb, sectors).map_err(MountError::from)
            .and_then(|()| self.write_mapping_inode_and_path(ino, raw, previous, None, path, retired_leaf));
        result.map_err(|error| self.rollback_i_blocks_delta64(ino, sectors, previous, error))
    }

    /// Mapping exclusion stabilizes the planned root; unrelated current inode
    /// fields and sector deltas remain owned by their respective publishers.
    /// # C: O(path blocks * block size + inode size)
    pub(super) fn write_mapping_inode_and_path(&self, ino: u32, raw: &[u8], previous: u64,
        meta: Option<super::meta::InodeMetaUpdate>, path: Vec<StagedBlock>, retired_leaf: Option<u64>) -> Result<(), MountError>
    {
        let sectors = inode::i_blocks(raw, &self.sb)?;
        let delta = i128::from(sectors) - i128::from(previous);
        let flags = u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap());
        let size = u64::from(u32::from_le_bytes(raw[4..8].try_into().unwrap()))
            | u64::from(u32::from_le_bytes(raw[0x6c..0x70].try_into().unwrap())) << 32;
        self.modify_inode_and_path(ino, true, path, retired_leaf, |current| {
            current[0x28..0x28 + inode::I_BLOCK_LEN].copy_from_slice(&raw[0x28..0x28 + inode::I_BLOCK_LEN]);
            let current_size = u64::from(u32::from_le_bytes(current[4..8].try_into().unwrap()))
                | u64::from(u32::from_le_bytes(current[0x6c..0x70].try_into().unwrap())) << 32;
            let size = size.max(current_size);
            current[4..8].copy_from_slice(&(size as u32).to_le_bytes());
            current[0x6c..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
            let mask = inode::EXT4_EXTENTS_FL | inode::EXT4_INLINE_DATA_FL | crate::EXT4_INDEX_FL;
            let current_flags = u32::from_le_bytes(current[0x20..0x24].try_into().unwrap());
            current[0x20..0x24].copy_from_slice(&((current_flags & !mask) | (flags & mask)).to_le_bytes());
            let sectors = u64::try_from(i128::from(inode::i_blocks(current, &self.sb)?) + delta)
                .map_err(|_| MountError::BadBlock)?;
            inode::set_i_blocks(current, &self.sb, sectors)?;
            if let Some(meta) = meta { self.stamp_inode_meta_fields(current, meta); }
            Ok(())
        })
    }

    /// Full-slot initialization/raw repair and mapping edits share publication.
    /// # C: O(path blocks * block size + inode size)
    pub(super) fn write_inode_and_path(&self, ino: u32, bytes: &[u8], datasync: bool,
        path: Vec<StagedBlock>, retired_leaf: Option<u64>) -> Result<(), MountError>
    {
        if bytes.len() != self.sb.inode_size as usize { return Err(MountError::Inode(inode::InodeError::BadLen)); }
        self.modify_inode_and_path(ino, datasync, path, retired_leaf,
            |current| { current.copy_from_slice(bytes); Ok(()) })
    }

    fn modify_inode_and_path(&self, ino: u32, datasync: bool, path: Vec<StagedBlock>, retired_leaf: Option<u64>,
        mut modify: impl FnMut(&mut [u8]) -> Result<(), MountError>) -> Result<(), MountError>
    {
        let offset = self.inode_byte_offset(ino)?;
        let mut ranges: Vec<_> = path.iter().map(|block| (block.target_lba * u64::from(self.sb.block_size), block.data.len())).collect();
        ranges.push((offset, self.sb.inode_size as usize));
        let callback = |index: usize, current: &mut [u8]| {
            if let Some(block) = path.get(index) { current.copy_from_slice(&block.data); }
            else {
                #[cfg(not(target_os = "oxide-kernel"))]
                self.check_inode_write_for_tests(ino)?;
                modify(current)?;
                crate::csum::stamp_inode_csum(&self.sb, ino, current);
            }
            Ok(())
        };
        if let Some(leaf) = retired_leaf {
            if !path.is_empty() { return Err(MountError::BadBlock); }
            self.free_blocks_with_metadata_modify(&[leaf], &ranges, callback)?;
        } else {
            self.metadata_modify_ranges(&ranges, callback)?;
        }
        self.mark_inode_dirty(ino, datasync);
        Ok(())
    }
}
