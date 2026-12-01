//! Linux ext4 `system_blks` ownership and inode extent block validation.

use alloc::vec::Vec;

use crate::gdt;
use crate::superblock::Superblock;

/// Build the immutable reserved-system-block ranges Linux keeps in its
/// `system_blks` tree. Ranges are half-open filesystem-block intervals.
/// # C: O(groups)
pub(crate) fn build_system_zones(
    sb: &Superblock, superblock_offset: u64, gdt_buf: &[u8],
) -> Vec<(u64, u64)> {
    let mut zones = Vec::new();
    let mut add = |start: u64, len: u64| { if len != 0 { zones.push((start, start.saturating_add(len))); } };
    add(0, sb.first_data_block as u64);
    let bs = u64::from(sb.block_size);
    add(superblock_offset / bs, 1);
    let gdt_blocks = (gdt_buf.len() as u64 + bs - 1) / bs;
    if sb.feature_incompat & crate::superblock::INCOMPAT_MMP != 0 {
        add(sb.mmp_block, 1);
    }
    if sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0 {
        let gdt_start = superblock_offset / bs + 1;
        add(gdt_start, gdt_blocks);
    } else {
        for block in 0..gdt_blocks {
            let byte = crate::mount::gdt_block_byte_offset_for(
                sb, superblock_offset, block as u32,
            );
            add(byte / bs, 1);
        }
    }
    let inode_blocks = (u64::from(sb.inodes_per_group) * u64::from(sb.inode_size) + bs - 1) / bs;
    for group in 0..sb.group_count() {
        let first = u64::from(sb.first_data_block) + u64::from(group) * u64::from(sb.blocks_per_group);
        if sb.group_has_super(group) {
            add(first, 1);
            if sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0 {
                add(first + 1, gdt_blocks);
            }
        }
        let Ok(desc) = gdt::parse_descriptor(gdt_buf, group, sb) else { continue; };
        add(desc.block_bitmap, 1);
        add(desc.inode_bitmap, 1);
        add(desc.inode_table, inode_blocks);
    }
    zones.sort_unstable_by_key(|zone| zone.0);
    zones
}

impl crate::mount::Mount {
    /// Reject a file extent that overlaps filesystem-owned metadata or leaves
    /// the filesystem. Linux returns a bad mapping rather than reading a
    /// superblock, bitmap, or inode table as user file data. # C: O(zones)
    pub(crate) fn check_inode_blocks(&self, start: u64, len: u64) -> Result<(), crate::mount::MountError> {
        let zones = if self.behaviour().block_validity { self.system_zones.as_slice() } else { &[] };
        if !range_allowed(zones, self.sb.first_data_block, self.sb.blocks_count(), start, len) {
            return Err(crate::mount::MountError::BadBlock);
        }
        Ok(())
    }
}

fn range_allowed(zones: &[(u64, u64)], first_data: u32, total: u64, start: u64, len: u64) -> bool {
    // ext4_sb_block_valid checks geometry even when the system-zone tree is absent.
    if start <= u64::from(first_data) { return false; }
    let Some(end) = start.checked_add(len) else { return false; };
    end <= total && !zones.iter().any(|&(lo, hi)| start < hi && lo < end)
}

#[cfg(test)]
mod tests {
    use super::range_allowed;
    use crate::superblock::{Superblock, EXT4_SUPER_MAGIC, INCOMPAT_64BIT, INCOMPAT_META_BG};

    fn meta_sb() -> Superblock {
        let mut bytes = [0u8; crate::superblock::SUPERBLOCK_LEN];
        bytes[0x04..0x08].copy_from_slice(&65536u32.to_le_bytes());
        bytes[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
        bytes[0x18..0x1c].copy_from_slice(&2u32.to_le_bytes());
        bytes[0x1c..0x20].copy_from_slice(&2u32.to_le_bytes());
        bytes[0x20..0x24].copy_from_slice(&32768u32.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&32768u32.to_le_bytes());
        bytes[0x28..0x2c].copy_from_slice(&1024u32.to_le_bytes());
        bytes[0x38..0x3a].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
        bytes[0x58..0x5a].copy_from_slice(&256u16.to_le_bytes());
        bytes[0x60..0x64].copy_from_slice(&(INCOMPAT_64BIT | INCOMPAT_META_BG).to_le_bytes());
        bytes[0x64..0x68].copy_from_slice(&crate::superblock::RO_COMPAT_SPARSE_SUPER.to_le_bytes());
        bytes[0xfe..0x100].copy_from_slice(&64u16.to_le_bytes());
        bytes[0x104..0x108].copy_from_slice(&1u32.to_le_bytes());
        Superblock::parse(&bytes).expect("meta_bg superblock")
    }

    #[test]
    fn block_validity_rejects_reserved_and_out_of_range_runs() {
        let zones = [(0, 2), (8, 10)];
        assert!(!range_allowed(&zones, 0, 32, 1, 1));
        assert!(!range_allowed(&zones, 0, 32, 9, 2));
        assert!(!range_allowed(&zones, 0, 32, 31, 2));
        assert!(!range_allowed(&zones, 0, 32, u64::MAX, 1));
        assert!(range_allowed(&zones, 0, 32, 2, 6));
        assert!(range_allowed(&[], 0, 32, 1, 1));
    }

    #[test]
    fn meta_bg_descriptor_blocks_follow_their_group_geometry() {
        let sb = meta_sb();
        assert_eq!(crate::mount::gdt_block_byte_offset_for(
            &sb, crate::superblock::SUPERBLOCK_OFFSET, 0), 4096);
        assert_eq!(crate::mount::gdt_block_byte_offset_for(
            &sb, crate::superblock::SUPERBLOCK_OFFSET, 1), 32768u64 * 64 * 4096);
        let backup = 32768u64 * 1024;
        assert_eq!(crate::mount::gdt_block_byte_offset_for(&sb, backup, 0),
            backup + u64::from(sb.block_size));
    }
}

#[cfg(test)]
#[path = "../tests/block_validity_zones.rs"]
mod block_validity_zones;
