//! Normalized buddy reservations carry the actual disk grant separately.
use alloc::vec::Vec;
use core::ops::Range;
#[derive(Clone, Copy)]
pub(crate) enum PreallocOwner { Inode(u32), Group(usize) }

#[derive(Clone, Copy)]
pub(crate) struct PreallocRequest {
    pub(crate) owner: PreallocOwner,
    pub(crate) logical: u32,
    pub(crate) offset: u32,
    pub(crate) requested: u32,
}

/// Return only complete allocation clusters outside the cluster span touched
/// by the caller. Edge fragments stay owned by the caller's implied cluster.
/// `allocated.start` is the physical start of an allocation cluster.
pub(crate) fn unclaimed_cluster_blocks(allocated: Range<u64>, claimed: Range<u64>, ratio: u32)
    -> Option<(Vec<u64>, Vec<u64>)> {
    if ratio == 0 || allocated.start > claimed.start || claimed.start > claimed.end
        || claimed.end > allocated.end { return None; }
    let ratio = u64::from(ratio);
    let start_off = claimed.start.saturating_sub(allocated.start);
    let end_off = claimed.end.saturating_sub(allocated.start);
    let prefix_end = allocated.start + (start_off / ratio) * ratio;
    let suffix_start = allocated.start + end_off.div_ceil(ratio) * ratio;
    let prefix = (allocated.start..prefix_end.min(allocated.end)).collect();
    let suffix = (suffix_start.min(allocated.end)..allocated.end).collect();
    Some((prefix, suffix))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use super::unclaimed_cluster_blocks;

    #[test]
    fn excludes_both_clusters_touched_by_an_unaligned_claim() {
        let (prefix, suffix) = unclaimed_cluster_blocks(80..112, 86..98, 8).unwrap();
        assert_eq!(prefix, Vec::<u64>::new());
        assert_eq!(suffix, (104..112).collect::<Vec<_>>());
    }

    #[test]
    fn preserves_complete_prefix_and_suffix_clusters() {
        let (prefix, suffix) = unclaimed_cluster_blocks(80..120, 96..104, 8).unwrap();
        assert_eq!(prefix, (80..96).collect::<Vec<_>>());
        assert_eq!(suffix, (104..120).collect::<Vec<_>>());
    }

    #[test]
    fn rejects_a_claim_outside_the_allocation() {
        assert!(unclaimed_cluster_blocks(80..112, 72..88, 8).is_none());
        assert!(unclaimed_cluster_blocks(80..112, 104..120, 8).is_none());
    }
}
