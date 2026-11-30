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
    /// The inode's reference owns its quota charge. Retire that charge with
    /// successful detachment, independently of later final inode deletion.
    /// # C: O(entries + released EA extents)
    pub(crate) fn free_external_xattr_for_deletion(&self, ino: u32) -> Result<(), MountError> {
        let (mut bytes, _) = self.read_inode_bytes(ino)?;
        let block = Self::file_acl_of(&bytes);
        let mut refs = Vec::new();
        self.collect_ibody_ea_refs(&bytes, &mut refs);
        for ea in refs { self.put_ea_inode(ea)?; }
        if block == 0 { return Ok(()); }

        let image = self.read_metadata_block(block)?;
        let old_sectors = Self::i_blocks_of(&bytes);
        Self::detach_external_block(&mut bytes, self.sb.block_size as usize);
        let sectors = Self::i_blocks_of(&bytes);
        self.account_i_blocks_delta(ino, old_sectors, sectors)?;
        if let Err(error) = self.write_inode_bytes(ino, &bytes) {
            return Err(self.rollback_i_blocks_delta(ino, sectors, old_sectors, error));
        }
        self.release_xattr_block(block, &image)
    }
}
