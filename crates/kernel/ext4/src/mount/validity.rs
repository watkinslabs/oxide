//! Linux ext4 `system_blks` ownership and inode extent block validation.

use alloc::vec::Vec;

use crate::gdt;
use crate::superblock::{INCOMPAT_FLEX_BG, Superblock};

fn fixed_system_zones(sb: &Superblock, superblock_offset: u64, gdt_len: usize)
    -> Vec<(u64, u64)>
{
    let mut zones = Vec::new();
    let mut add = |start: u64, len: u64| {
        if len != 0 { zones.push((start, start.saturating_add(len))); }
    };
    add(0, sb.first_data_block as u64);
    let bs = u64::from(sb.block_size);
    add(superblock_offset / bs, 1);
    let gdt_blocks = (gdt_len as u64 + bs - 1) / bs;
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
    for group in 0..sb.group_count() {
        if !sb.group_has_super(group) { continue; }
        let first = u64::from(sb.first_data_block)
            + u64::from(group) * u64::from(sb.blocks_per_group);
        add(first, 1);
        if sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0 {
            add(first + 1, gdt_blocks + u64::from(sb.reserved_gdt_blocks));
        }
    }
    zones
}

fn normalize_zones(zones: &mut Vec<(u64, u64)>) {
    let pending = core::mem::take(zones);
    for (start, end) in pending {
        let first = zones.partition_point(|&(_, hi)| hi < start);
        let mut merged_end = end;
        let mut last = first;
        while last < zones.len() && zones[last].0 <= merged_end {
            merged_end = merged_end.max(zones[last].1);
            last += 1;
        }
        if first == last {
            zones.insert(first, (start, end));
        } else {
            let merged_start = start.min(zones[first].0);
            zones[first] = (merged_start, merged_end);
            zones.drain(first + 1..last);
        }
    }
}

/// Insert one range into the canonical sorted system-zone set. Linux's
/// `add_system_zone` does the same operation in its rbtree: reject overlap,
/// then coalesce adjacent ranges. Journal discovery adds only a few ranges,
/// so retaining the compact vector avoids a second tree without re-sorting
/// every group-owned range on the mount task's stack. # C: O(zones)
pub(crate) fn add_system_zone(
    zones: &mut Vec<(u64, u64)>, start: u64, end: u64,
) -> Result<(), gdt::GdtError> {
    if start >= end { return Err(gdt::GdtError::BadGeometry); }
    let index = zones.partition_point(|&(lo, _)| lo < start);
    let left = index.checked_sub(1);
    if left.is_some_and(|slot| zones[slot].1 > start)
        || zones.get(index).is_some_and(|&(lo, _)| end > lo)
    {
        return Err(gdt::GdtError::BadGeometry);
    }
    let joins_right = zones.get(index).is_some_and(|&(lo, _)| end == lo);
    if let Some(slot) = left.filter(|&slot| zones[slot].1 == start) {
        if joins_right {
            zones[slot].1 = zones[index].1;
            zones.remove(index);
        } else {
            zones[slot].1 = end;
        }
    } else if joins_right {
        zones[index].0 = start;
    } else {
        zones.insert(index, (start, end));
    }
    Ok(())
}

fn overlaps_sorted(zones: &[(u64, u64)], start: u64, end: u64) -> bool {
    let index = zones.partition_point(|&(_, hi)| hi <= start);
    zones.get(index).is_some_and(|&(lo, _)| lo < end)
}

/// Admit every descriptor pointer and return the one immutable reserved-range
/// set consumed by block-validity checks. # C: O(groups log groups)
pub(crate) fn admit_system_zones(
    sb: &Superblock, superblock_offset: u64, gdt_buf: &[u8],
) -> Result<Vec<(u64, u64)>, gdt::GdtError> {
    let mut zones = fixed_system_zones(sb, superblock_offset, gdt_buf.len());
    normalize_zones(&mut zones);
    let mut descriptor_zones = Vec::with_capacity(sb.group_count() as usize * 3);
    let bs = u64::from(sb.block_size);
    let inode_blocks = (u64::from(sb.inodes_per_group) * u64::from(sb.inode_size) + bs - 1) / bs;
    let flex = sb.feature_incompat & INCOMPAT_FLEX_BG != 0;
    for group in 0..sb.group_count() {
        let desc = gdt::parse_descriptor(gdt_buf, group, sb)?;
        let group_first = u64::from(sb.first_data_block)
            + u64::from(group) * u64::from(sb.blocks_per_group);
        let group_end = group_first.saturating_add(u64::from(sb.blocks_per_group))
            .min(sb.blocks_count());
        for (start, len) in [(desc.block_bitmap, 1), (desc.inode_bitmap, 1),
                             (desc.inode_table, inode_blocks)] {
            let end = start.checked_add(len).ok_or(gdt::GdtError::BadGeometry)?;
            if start < u64::from(sb.first_data_block) || end > sb.blocks_count()
                || (!flex && (start < group_first || end > group_end))
                || overlaps_sorted(&zones, start, end)
            {
                return Err(gdt::GdtError::BadGeometry);
            }
            add_system_zone(&mut descriptor_zones, start, end)?;
        }
    }
    for (start, end) in descriptor_zones {
        add_system_zone(&mut zones, start, end)?;
    }
    Ok(zones)
}

/// Build the immutable reserved-system-block ranges Linux keeps in its
/// `system_blks` tree. Ranges are half-open filesystem-block intervals.
/// # C: O(groups)
#[cfg(test)]
pub(crate) fn build_system_zones(
    sb: &Superblock, superblock_offset: u64, gdt_buf: &[u8],
) -> Vec<(u64, u64)> {
    let mut zones = fixed_system_zones(sb, superblock_offset, gdt_buf.len());
    let mut add = |start: u64, len: u64| { if len != 0 { zones.push((start, start.saturating_add(len))); } };
    let bs = u64::from(sb.block_size);
    let inode_blocks = (u64::from(sb.inodes_per_group) * u64::from(sb.inode_size) + bs - 1) / bs;
    for group in 0..sb.group_count() {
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
        if !range_allowed(zones, self.sb.first_data_block, self.blocks_count(), start, len) {
            return Err(crate::mount::MountError::BadBlock);
        }
        Ok(())
    }
}

pub(crate) fn range_allowed(zones: &[(u64, u64)], first_data: u32, total: u64, start: u64, len: u64) -> bool {
    // ext4_sb_block_valid checks geometry even when the system-zone tree is absent.
    if start <= u64::from(first_data) { return false; }
    let Some(end) = start.checked_add(len) else { return false; };
    end <= total && !zones.iter().any(|&(lo, hi)| start < hi && lo < end)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use super::{add_system_zone, admit_system_zones, range_allowed};
    use crate::gdt::GdtError;
    use crate::superblock::{Superblock, EXT4_SUPER_MAGIC, INCOMPAT_64BIT,
        INCOMPAT_FLEX_BG, INCOMPAT_META_BG};

    #[test]
    fn journal_system_zones_insert_coalesce_and_reject_overlap() {
        let mut zones = vec![(10, 20), (30, 40)];
        add_system_zone(&mut zones, 20, 30).unwrap();
        assert_eq!(zones, vec![(10, 40)]);
        add_system_zone(&mut zones, 50, 60).unwrap();
        add_system_zone(&mut zones, 45, 50).unwrap();
        assert_eq!(zones, vec![(10, 40), (45, 60)]);
        assert_eq!(add_system_zone(&mut zones, 39, 46), Err(GdtError::BadGeometry));
        assert_eq!(add_system_zone(&mut zones, 45, 46), Err(GdtError::BadGeometry));
        assert_eq!(zones, vec![(10, 40), (45, 60)]);
    }

    fn two_group_descriptors(sb: &Superblock) -> Vec<u8> {
        let size = usize::from(sb.desc_size);
        let mut descriptors = vec![0u8; size * 2];
        for (slot, (block_bitmap, inode_bitmap, inode_table)) in descriptors
            .chunks_exact_mut(size)
            .zip([(10u32, 11u32, 12u32), (8210, 8211, 8212)])
        {
            slot[0..4].copy_from_slice(&block_bitmap.to_le_bytes());
            slot[4..8].copy_from_slice(&inode_bitmap.to_le_bytes());
            slot[8..12].copy_from_slice(&inode_table.to_le_bytes());
        }
        descriptors
    }

    fn two_group_sb() -> Superblock {
        let mut sb = Superblock::parse(include_bytes!("../../tests/mini.img")
            .get(1024..2048).unwrap()).unwrap();
        sb.blocks_count_lo = 16385;
        sb.blocks_count_hi = 0;
        sb.feature_incompat &= !INCOMPAT_FLEX_BG;
        sb
    }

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
    fn descriptor_geometry_requires_own_group_without_flex_bg() {
        let sb = two_group_sb();
        let mut descriptors = two_group_descriptors(&sb);
        let second = usize::from(sb.desc_size);
        descriptors[second..second + 4].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(admit_system_zones(&sb, 1024, &descriptors), Err(GdtError::BadGeometry));

        let mut flex = sb;
        flex.feature_incompat |= INCOMPAT_FLEX_BG;
        assert!(admit_system_zones(&flex, 1024, &descriptors).is_ok());
    }

    #[test]
    fn descriptor_metadata_ranges_must_not_overlap() {
        let sb = two_group_sb();
        let mut descriptors = two_group_descriptors(&sb);
        let second = usize::from(sb.desc_size);
        descriptors[second + 4..second + 8].copy_from_slice(&8210u32.to_le_bytes());
        assert_eq!(admit_system_zones(&sb, 1024, &descriptors), Err(GdtError::BadGeometry));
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
