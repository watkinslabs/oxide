use crate::{dir, Inode, Mount, MountError};

impl Mount {
    /// Insert into an already allocated leaf, composing mkdir's parent count
    /// from its current inode slot in the same publication. # C: O(block_size)
    pub(crate) fn publish_dir_leaf_insert(&self, parent: &Inode, logical: u32,
        name: &[u8], child: u32, file_type: u8, parent_link: bool) -> Result<(), MountError>
    {
        let bs = u64::from(self.sb.block_size);
        let physical = self.resolve_pblock(parent, logical)?;
        let inode_offset = if parent_link { Some(self.inode_byte_offset(parent.ino)?) } else { None };
        let mut ranges = alloc::vec![(physical * bs, bs as usize)];
        if let Some(offset) = inode_offset { ranges.push((offset, self.sb.inode_size as usize)); }
        self.metadata_modify_ranges(&ranges, |index, bytes| {
            if index == 0 {
                if !crate::csum::verify_dirent_tail(&self.sb, parent.ino, parent.generation, bytes) {
                    return Err(MountError::BadChecksum);
                }
                let usable = crate::csum::dir_usable_len(&self.sb, bytes.len());
                dir::insert(&mut bytes[..usable], child, file_type, name).map_err(MountError::Dir)?;
                crate::csum::stamp_dirent_tail(&self.sb, parent.ino, parent.generation, bytes);
            } else { self.modify_inode_nlink(parent.ino, bytes, 1, None)?; }
            Ok(())
        })?;
        if parent_link { self.mark_inode_dirty(parent.ino, false); }
        Ok(())
    }

    pub(super) fn publish_inline_dir_insert(&self, parent: &Inode, child: u32, file_type: u8,
        name: &[u8], parent_link: bool) -> Result<bool, MountError>
    {
        let offset = self.inode_byte_offset(parent.ino)?;
        self.metadata_modify_ranges(&[(offset, self.sb.inode_size as usize)], |_, bytes| {
            super::super::inline::insert_inline_dir_entry(self, parent, bytes, child, file_type, name)?;
            if parent_link { self.modify_inode_nlink(parent.ino, bytes, 1, None)?; }
            else {
                #[cfg(not(target_os = "oxide-kernel"))]
                self.check_inode_write_for_tests(parent.ino)?;
                crate::csum::stamp_inode_csum(&self.sb, parent.ino, bytes);
            }
            Ok(())
        })?;
        self.mark_inode_dirty(parent.ino, false);
        Ok(true)
    }
}
