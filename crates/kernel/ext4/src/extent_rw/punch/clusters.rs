//! Decide which detached data clusters have no surviving inode mapping.

use alloc::{collections::BTreeSet, vec::Vec};
use core::ops::Range;
use crate::{inode::Extent, Superblock, MountError};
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

/// Count distinct allocation clusters named by physical blocks. # C: O(N log N)
pub(super) fn physical_cluster_count(sb: &Superblock, blocks: &[u64]) -> Result<u64, MountError> {
    let mut clusters = BTreeSet::new();
    for &block in blocks {
        if block >= sb.blocks_count() { return Err(MountError::BadBlock); }
        clusters.insert(sb.block_to_cluster(block));
    }
    Ok(clusters.len() as u64)
}

/// Count distinct physical allocation clusters covered by extent records.
/// Ranges are merged after sorting, so implied mappings into an already-owned
/// cluster are counted once without walking every data block. # C: O(N log N)
pub(super) fn extent_cluster_count(sb: &Superblock, extents: &[Extent]) -> Result<u64, MountError> {
    let mut ranges = Vec::with_capacity(extents.len());
    for extent in extents {
        let len = u64::from(extent.real_len());
        if len == 0 { return Err(MountError::CorruptExtentTree); }
        let start = extent.start_lba();
        let last = start.checked_add(len - 1).ok_or(MountError::BadBlock)?;
        if last >= sb.blocks_count() { return Err(MountError::BadBlock); }
        ranges.push((sb.block_to_cluster(start), sb.block_to_cluster(last) + 1));
    }
    ranges.sort_unstable();
    let mut total = 0u64;
    let mut current: Option<(u64, u64)> = None;
    for (start, end) in ranges {
        match current {
            Some((lo, hi)) if start <= hi => current = Some((lo, hi.max(end))),
            Some((lo, hi)) => {
                total = total.checked_add(hi - lo).ok_or(MountError::BadBlock)?;
                current = Some((start, end));
            }
            None => current = Some((start, end)),
        }
    }
    if let Some((lo, hi)) = current { total = total.checked_add(hi - lo).ok_or(MountError::BadBlock)?; }
    Ok(total)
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

    fn extent(logical: u32, phys: u64, len: u16) -> Extent {
        Extent { block: logical, len, start_hi: (phys >> 32) as u16, start_lo: phys as u32 }
    }

    #[test]
    fn extent_accounting_merges_shared_and_adjacent_clusters() {
        let extents = [extent(0, 80, 2), extent(20, 86, 4), extent(40, 96, 8)];
        assert_eq!(extent_cluster_count(&sb(), &extents).unwrap(), 3);
    }

    #[test]
    fn physical_release_accounting_deduplicates_cluster_blocks() {
        assert_eq!(physical_cluster_count(&sb(), &[80, 81, 87, 96]).unwrap(), 2);
    }
}
