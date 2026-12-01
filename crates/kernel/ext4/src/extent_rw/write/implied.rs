//! Reuse a physical cluster already owned by a neighbouring extent.

use crate::Superblock;
use super::super::PhysRun;

/// Linux `get_implied_cluster_alloc`: map a hole from the physical cluster
/// already established by an extent in the same logical cluster. No bitmap or
/// free-counter mutation occurs because that cluster is already allocated.
/// # C: O(extents + returned blocks)
pub(super) fn implied_cluster_blocks(
    sb: &Superblock, extents: &[PhysRun], logical: u32, want: u32,
) -> Option<alloc::vec::Vec<u64>> {
    if !sb.has_bigalloc() || want == 0 { return None; }
    let ratio = sb.cluster_ratio;
    let logical_cluster = logical / ratio;
    let logical_offset = logical % ratio;
    let cluster_end = logical.checked_sub(logical_offset)?.checked_add(ratio)?;
    let next_mapped = extents.iter().filter(|run| run.logical > logical)
        .map(|run| run.logical).min().unwrap_or(u32::MAX);
    let len = want.min(cluster_end - logical).min(next_mapped.saturating_sub(logical));
    if len == 0 { return None; }

    for run in extents {
        let run_end = run.logical.checked_add(run.len)?;
        if logical >= run.logical && logical < run_end { return None; }
        let candidate_logical = if run_end <= logical {
            run_end.checked_sub(1)?
        } else {
            run.logical
        };
        if candidate_logical / ratio != logical_cluster { continue; }
        let candidate_phys = run.phys.checked_add(u64::from(candidate_logical - run.logical))?;
        if sb.block_cluster_offset(candidate_phys) != candidate_logical % ratio { continue; }
        let cluster_start = sb.cluster_start_block(candidate_phys);
        let first = cluster_start.checked_add(u64::from(logical_offset))?;
        return Some((0..len).map(|offset| first + u64::from(offset)).collect());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::superblock::{EXT4_SUPER_MAGIC, INCOMPAT_EXTENTS, RO_COMPAT_BIGALLOC,
        SB_OFF_FEATURE_RO_COMPAT, SUPERBLOCK_LEN};

    fn sb() -> Superblock {
        let mut bytes = [0u8; SUPERBLOCK_LEN];
        bytes[0x04..0x08].copy_from_slice(&32768u32.to_le_bytes());
        bytes[0x18..0x1c].copy_from_slice(&2u32.to_le_bytes());
        bytes[0x1c..0x20].copy_from_slice(&5u32.to_le_bytes());
        bytes[0x20..0x24].copy_from_slice(&32768u32.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
        bytes[0x38..0x3a].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
        bytes[0x58..0x5a].copy_from_slice(&256u16.to_le_bytes());
        bytes[0x60..0x64].copy_from_slice(&INCOMPAT_EXTENTS.to_le_bytes());
        bytes[SB_OFF_FEATURE_RO_COMPAT..SB_OFF_FEATURE_RO_COMPAT + 4]
            .copy_from_slice(&RO_COMPAT_BIGALLOC.to_le_bytes());
        Superblock::parse(&bytes).unwrap()
    }

    fn run(logical: u32, phys: u64, len: u32) -> PhysRun {
        PhysRun { logical, phys, len, unwritten: false }
    }

    #[test]
    fn reuses_left_extent_cluster_tail() {
        assert_eq!(implied_cluster_blocks(&sb(), &[run(0, 80, 3)], 3, 5),
            Some((83..88).collect()));
    }

    #[test]
    fn reuses_right_extent_cluster_prefix() {
        assert_eq!(implied_cluster_blocks(&sb(), &[run(5, 85, 3)], 0, 5),
            Some((80..85).collect()));
    }

    #[test]
    fn stops_before_an_extent_on_the_right() {
        let extents = [run(0, 80, 2), run(6, 86, 2)];
        assert_eq!(implied_cluster_blocks(&sb(), &extents, 2, 6),
            Some((82..86).collect()));
    }

    #[test]
    fn rejects_misaligned_physical_cluster_mapping() {
        assert_eq!(implied_cluster_blocks(&sb(), &[run(0, 81, 2)], 2, 1), None);
    }
}
