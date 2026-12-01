use alloc::vec::Vec;
use crate::{Mount, MountError};
use crate::jbd2::StagedBlock;

impl Mount {
    /// Append directory storage and its structural metadata as one prepared
    /// inode/extent publication. Caller retains directory and existing-buffer
    /// mutation ownership. Unpublished allocations retain ordinary allocator
    /// cleanup. # C: O(extent path + prepared metadata blocks)
    pub(crate) fn append_dir_with_metadata(&self, ino: u32, data: &[u8],
        mut prepared: Vec<StagedBlock>, add_flags: u32) -> Result<u32, MountError>
    {
        let bs = u64::from(self.sb.block_size);
        if data.len() != bs as usize { return Err(MountError::BadBlock); }
        let (mut raw, offset) = self.read_inode_bytes(ino)?;
        let mut inode = crate::Inode::parse(&raw, &self.sb)?;
        inode.ino = ino;
        if !inode.is_dir() { return Err(MountError::NotDir); }
        if !self.behaviour().dir_may_grow(inode.size) { return Err(MountError::NoSpace); }
        let logical = u32::try_from(inode.size.div_ceil(bs)).map_err(|_| MountError::BadBlock)?;
        match self.resolve_pblock(&inode, logical) {
            Err(MountError::NotFound) => {}
            Ok(_) => return Err(MountError::BadBlock),
            Err(error) => return Err(error),
        }
        if inode.i_flags & crate::inode::EXT4_EXTENTS_FL == 0 {
            self.write_legacy_at_inner_prepared(ino, u64::from(logical) * bs, data,
                None, None, prepared, add_flags)?;
            return Ok(logical);
        }
        let flags = inode.i_flags | add_flags;
        raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
        let new_size = inode.size.checked_add(bs).ok_or(MountError::BadBlock)?;
        let physical = self.alloc_extent_data_block_flags(
            ino, logical, self.group_of_block(self.resolve_pblock(&inode, 0)?),
            self.data_reserve_flags(ino))?;
        prepared.push(StagedBlock { target_lba: physical, data: data.to_vec() });
        self.insert_logical_block_with_metadata(ino, &mut raw, offset, logical, &[],
            new_size, false, true, Some(physical), self.sb.sectors_per_cluster(), true, prepared)
    }
}
