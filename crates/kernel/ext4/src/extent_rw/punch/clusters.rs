//! Decide which detached data clusters have no surviving inode mapping.

use alloc::{collections::BTreeSet, vec::Vec};
use core::ops::Range;
use crate::{Superblock, MountError};
use crate::extent_rw::collect::PhysRun;

/// Expand only wholly unreferenced candidate clusters into physical blocks.
/// A partial-cluster punch retains the bitmap allocation when any mapping
/// outside `removed` still references that physical cluster.
/// # C: O(candidates log candidates + candidates * extents)
pub(super) fn releasable_cluster_blocks(
    sb: &Superblock, extents: &[PhysRun], removed: Range<u64>, candidates: &[u64],
) -> Result<Vec<u64>, MountError> {
    let mut clusters = BTreeSet::new();
    for &block in candidates {
        if block >= sb.blocks_count() { return Err(MountError::BadBlock); }
        clusters.insert(sb.cluster_start_block(block));
    }
    let mut out = Vec::new();
    'cluster: for cluster in clusters {
        let cluster_end = cluster.checked_add(u64::from(sb.cluster_ratio))
            .ok_or(MountError::BadBlock)?;
        for run in extents {
            let run_end = run.phys.checked_add(u64::from(run.len)).ok_or(MountError::BadBlock)?;
            let overlap_start = run.phys.max(cluster);
            let overlap_end = run_end.min(cluster_end);
            if overlap_start >= overlap_end { continue; }
            let logical_start = u64::from(run.logical)
                .checked_add(overlap_start - run.phys).ok_or(MountError::BadBlock)?;
            let logical_end = logical_start.checked_add(overlap_end - overlap_start)
                .ok_or(MountError::BadBlock)?;
            if logical_start < removed.start || logical_end > removed.end {
                continue 'cluster;
            }
        }
        let end = cluster_end.min(sb.blocks_count());
        out.extend(cluster..end);
    }
    Ok(out)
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
    fn partial_removal_retains_shared_cluster() {
        let extents = [run(0, 80, 8)];
        assert!(releasable_cluster_blocks(&sb(), &extents, 2..6, &[82, 83, 84, 85])
            .unwrap().is_empty());
    }

    #[test]
    fn final_mapping_releases_whole_cluster_once() {
        let extents = [run(0, 80, 8)];
        assert_eq!(releasable_cluster_blocks(&sb(), &extents, 0..8, &[80, 81, 86, 87])
            .unwrap(), (80..88).collect::<Vec<_>>());
    }

    #[test]
    fn physical_neighbor_in_another_logical_run_retains_cluster() {
        let extents = [run(0, 80, 2), run(20, 86, 2)];
        assert!(releasable_cluster_blocks(&sb(), &extents, 0..2, &[80, 81])
            .unwrap().is_empty());
    }
}
