use crate::mount::Mount;
use crate::superblock::{INCOMPAT_64BIT, SB_OFF_BLOCKS_HI, SB_OFF_BLOCKS_LO, SB_OFF_INODES_COUNT,
    SUPERBLOCK_LEN};

fn decode_blocks_count(bytes: &[u8], has_64bit: bool) -> Option<u64> {
    let lo = u64::from(u32::from_le_bytes(
        bytes.get(SB_OFF_BLOCKS_LO..SB_OFF_BLOCKS_LO + 4)?.try_into().ok()?));
    let hi = if has_64bit {
        u64::from(u32::from_le_bytes(
            bytes.get(SB_OFF_BLOCKS_HI..SB_OFF_BLOCKS_HI + 4)?.try_into().ok()?))
    } else { 0 };
    Some(lo | hi << 32)
}

fn decode_inodes_count(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(SB_OFF_INODES_COUNT..SB_OFF_INODES_COUNT + 4)?
        .try_into().ok()?))
}

impl Mount {
    /// Total filesystem blocks from the canonical current superblock image.
    /// `Mount::sb` retains immutable format fields; it is not a second mutable
    /// geometry owner. # C: O(1) cached metadata read
    pub fn blocks_count(&self) -> u64 {
        let bs = u64::from(self.sb.block_size);
        let selected = self.superblock_offset();
        let lba = selected / bs;
        let inner = (selected % bs) as usize;
        loop {
            let epoch = {
                let state = self.state.lock();
                if let Some(block) = state.metadata_image(lba) {
                    return decode_blocks_count(&block[inner..],
                        self.sb.feature_incompat & INCOMPAT_64BIT != 0)
                        .filter(|blocks| *blocks > u64::from(self.sb.first_data_block))
                        .unwrap_or_else(|| self.sb.blocks_count());
                }
                state.metadata_epoch
            };
            let Ok(bytes) = super::io::read_byte_range(&*self.dev, selected, SUPERBLOCK_LEN)
                else { return self.sb.blocks_count(); };
            let state = self.state.lock();
            if let Some(block) = state.metadata_image(lba) {
                return decode_blocks_count(&block[inner..],
                    self.sb.feature_incompat & INCOMPAT_64BIT != 0)
                    .filter(|blocks| *blocks > u64::from(self.sb.first_data_block))
                    .unwrap_or_else(|| self.sb.blocks_count());
            }
            if state.metadata_epoch == epoch {
                return decode_blocks_count(&bytes,
                    self.sb.feature_incompat & INCOMPAT_64BIT != 0)
                    .filter(|blocks| *blocks > u64::from(self.sb.first_data_block))
                    .unwrap_or_else(|| self.sb.blocks_count());
            }
        }
    }

    /// Number of block groups in the canonical current geometry. # C: O(1)
    pub fn group_count(&self) -> u32 {
        if self.sb.blocks_per_group == 0 { return 0; }
        self.blocks_count().saturating_sub(u64::from(self.sb.first_data_block))
            .div_ceil(u64::from(self.sb.blocks_per_group)) as u32
    }

    /// Total filesystem inodes from the canonical current superblock image. # C: O(1)
    pub fn inodes_count(&self) -> u32 {
        let bs = u64::from(self.sb.block_size);
        let selected = self.superblock_offset();
        let lba = selected / bs;
        let inner = (selected % bs) as usize;
        loop {
            let epoch = {
                let state = self.state.lock();
                if let Some(block) = state.metadata_image(lba) {
                    return decode_inodes_count(&block[inner..]).filter(|count| *count != 0)
                        .unwrap_or(self.sb.inodes_count);
                }
                state.metadata_epoch
            };
            let Ok(bytes) = super::io::read_byte_range(&*self.dev, selected, SUPERBLOCK_LEN)
                else { return self.sb.inodes_count; };
            let state = self.state.lock();
            if let Some(block) = state.metadata_image(lba) {
                return decode_inodes_count(&block[inner..]).filter(|count| *count != 0)
                    .unwrap_or(self.sb.inodes_count);
            }
            if state.metadata_epoch == epoch {
                return decode_inodes_count(&bytes).filter(|count| *count != 0)
                    .unwrap_or(self.sb.inodes_count);
            }
        }
    }

    /// Locate an inode against the canonical current group geometry. # C: O(1)
    pub(crate) fn locate_inode(&self, ino: u32) -> Result<(u32, u32), crate::GdtError> {
        if ino == 0 || self.sb.inodes_per_group == 0
            || ino > self.group_count().saturating_mul(self.sb.inodes_per_group)
        {
            return Err(crate::GdtError::BadInode);
        }
        let index = ino - 1;
        Ok((index / self.sb.inodes_per_group, index % self.sb.inodes_per_group))
    }

}

#[cfg(test)]
mod tests {
    use super::{decode_blocks_count, decode_inodes_count};

    #[test]
    fn non_64bit_geometry_ignores_the_high_word() {
        let mut bytes = [0u8; crate::superblock::SUPERBLOCK_LEN];
        bytes[crate::superblock::SB_OFF_BLOCKS_LO..crate::superblock::SB_OFF_BLOCKS_LO + 4]
            .copy_from_slice(&7u32.to_le_bytes());
        bytes[crate::superblock::SB_OFF_BLOCKS_HI..crate::superblock::SB_OFF_BLOCKS_HI + 4]
            .copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(decode_blocks_count(&bytes, false), Some(7));
        assert_eq!(decode_blocks_count(&bytes, true), Some(7 | 9u64 << 32));
    }


    #[test]
    fn inode_geometry_comes_from_the_current_superblock_image() {
        let mut bytes = [0u8; crate::superblock::SUPERBLOCK_LEN];
        bytes[crate::superblock::SB_OFF_INODES_COUNT..crate::superblock::SB_OFF_INODES_COUNT + 4]
            .copy_from_slice(&257u32.to_le_bytes());
        assert_eq!(decode_inodes_count(&bytes), Some(257));
    }
}
