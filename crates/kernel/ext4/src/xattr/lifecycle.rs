use crate::mount::{Mount, MountError};

use alloc::vec::Vec;
use super::{BLOCK_HDR_LEN, EXT4_GOOD_OLD_INODE_SIZE, EXT4_XATTR_MAGIC, collect_ea_inode_refs};

impl Mount {
    /// Collect references only from a recognized in-inode xattr area. # C: O(entries)
    pub(super) fn collect_ibody_ea_refs(&self, raw: &[u8], refs: &mut Vec<u32>) {
        let extra = Self::extra_isize_of(raw, raw.len());
        let hdr = EXT4_GOOD_OLD_INODE_SIZE + extra;
        if extra != 0 && raw.get(hdr..hdr + 4) == Some(&EXT4_XATTR_MAGIC.to_le_bytes()) {
            collect_ea_inode_refs(raw, hdr + 4, raw.len(), refs);
        }
    }

    /// Only the final owner releases value references in the physical block.
    /// # C: O(entries + released EA extents)
    pub(super) fn release_xattr_block(&self, block: u64, image: &[u8]) -> Result<(), MountError> {
        if self.xattr_block_put(block)? {
            self.xattr_cache_remove(block, image);
            let mut refs = Vec::new();
            collect_ea_inode_refs(image, BLOCK_HDR_LEN, image.len(), &mut refs);
            for ino in refs { self.put_ea_inode(ino)?; }
            self.free_block(block)?;
        }
        Ok(())
    }

    /// Remove and free an inode's external xattr block during final deletion.
    /// The caller releases the inode's complete pre-deletion `i_blocks` quota
    /// charge, so this disk teardown must not emit a second quota delta.
    /// # C: O(entries + released EA extents)
    pub(crate) fn free_external_xattr_for_deletion(&self, ino: u32) -> Result<(), MountError> {
        let (mut bytes, _) = self.read_inode_bytes(ino)?;
        let block = Self::file_acl_of(&bytes);
        let mut refs = Vec::new();
        self.collect_ibody_ea_refs(&bytes, &mut refs);
        for ea in refs { self.put_ea_inode(ea)?; }
        if block == 0 { return Ok(()); }

        let image = self.read_metadata_block(block)?;
        Self::detach_external_block(&mut bytes, self.sb.block_size as usize);
        self.write_inode_bytes(ino, &bytes)?;
        self.release_xattr_block(block, &image)
    }
}
