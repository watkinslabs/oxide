// `mb_optimize_scan=` — the order the block allocator visits block groups in.
//
// UNGATED: the option changes nothing else, so the order IS the option, and it
// is decided here where `cargo test` can drive it without a device.

/// Group count from which the allocator stops scanning groups in plain group
/// order by default. Below it a linear walk visits every group cheaply; above
/// it, a filesystem whose early groups are full makes that walk pay for its
/// whole length on every allocation.
pub const LINEAR_SCAN_THRESHOLD: u32 =
    crate::mount_opts::behaviour::MB_DEFAULT_LINEAR_SCAN_THRESHOLD;

/// Whether a filesystem of `groups` groups scans in free-space order when the
/// mount named no preference. # C: O(1)
pub fn optimize_scan_default(groups: u32) -> bool { groups >= LINEAR_SCAN_THRESHOLD }

/// Whether a request enters the power-of-two buddy criterion. # C: O(1)
pub fn order2_eligible(count: u32, minimum_fls: u32) -> bool {
    count > 1 && count.is_power_of_two() && count.ilog2() + 1 >= minimum_fls
}

/// Return the largest power-of-two free order represented by a bitmap.
/// The summary is advisory; the bitmap remains the allocation authority.
/// # C: O(max_bits)
pub fn largest_free_order(bitmap: &[u8], max_bits: u32) -> Option<u8> {
    free_space_orders(bitmap, max_bits).0
}

/// Derive largest-run and average-fragment orders in one bitmap walk.
/// # C: O(max_bits)
pub fn free_space_orders(bitmap: &[u8], max_bits: u32) -> (Option<u8>, Option<u8>) {
    let (mut best, mut run, mut free, mut fragments) = (0u32, 0u32, 0u32, 0u32);
    let bytes = max_bits.div_ceil(8) as usize;
    for start in (0..bytes).step_by(8) {
        let count = (max_bits - start as u32 * 8).min(64);
        let mask = if count == 64 { u64::MAX } else { (1u64 << count) - 1 };
        let mut packed = [0u8; 8];
        let len = (bytes - start).min(8);
        packed[..len].copy_from_slice(&bitmap[start..start + len]);
        let mut clear = !u64::from_le_bytes(packed) & mask;
        free += clear.count_ones();
        fragments += (clear & !(clear << 1)).count_ones();
        if run != 0 && clear & 1 != 0 { fragments -= 1; }
        if clear == mask { run += count; best = best.max(run); continue; }
        let mut end = 0;
        while clear != 0 {
            let gap = clear.trailing_zeros();
            let len = (clear >> gap).trailing_ones();
            if gap != 0 { run = 0; }
            run += len;
            best = best.max(run);
            let consumed = gap + len;
            end += consumed;
            if consumed == 64 { break; }
            clear >>= consumed;
        }
        if end != count { run = 0; }
    }
    if fragments == 0 { return (None, None); }
    (Some((u32::BITS - 1 - best.leading_zeros()) as u8),
     Some(fragment_order_for_len(free / fragments)))
}

/// Return Linux mballoc's average-fragment xarray order for `len`.
/// This mirrors `mb_avg_fragment_size_order()`: `fls(len) - 2`, with
/// one-block fragments in order zero. # C: O(1)
pub fn fragment_order_for_len(len: u32) -> u8 {
    if len <= 1 { return 0; }
    (u32::BITS - 1 - len.leading_zeros()).saturating_sub(1) as u8
}

/// Return Linux mballoc's progressively trimmed goal length for the
/// `CR_BEST_AVAIL_LEN` fallback. The caller supplies a one-based trim order:
/// trim 1 halves the original power-of-two goal, trim 2 quarters it, and so
/// on. The real request is never changed; this is only the fragment-size
/// threshold used to choose a candidate group. # C: O(1)
pub fn best_available_goal_len(len: u32, trim_order: u8) -> Option<u32> {
    if len == 0 { return None; }
    let order = (u32::BITS - 1 - len.leading_zeros()) as u8;
    if trim_order > order { return Some(1); }
    Some(1u32 << u32::from(order - trim_order))
}

/// Scan goals for Linux's best-available criterion. The real allocation
/// request is never shortened; these goals only select average-fragment index
/// candidates, and this is the single owner of progressive trimming. # C: O(max_trim)
pub fn best_available_goals(len: u32, enabled: bool, max_trim: u32) -> alloc::vec::Vec<u32> {
    if len == 0 { return alloc::vec::Vec::new(); }
    let mut goals = alloc::vec![len];
    if enabled {
        for trim in 1..=max_trim.min(u32::from(u8::MAX)) {
            if let Some(goal) = best_available_goal_len(len, trim as u8) {
                if !goals.contains(&goal) { goals.push(goal); }
            }
        }
    }
    goals
}

/// Return Linux mballoc's order for the average free-fragment size.
/// `bb_free / bb_fragments` is classified by the same `fls(len) - 2`
/// function used by the reference implementation; groups with no free
/// fragment have no entry. # C: O(max_bits)
pub fn average_fragment_order(bitmap: &[u8], max_bits: u32) -> Option<u8> {
    free_space_orders(bitmap, max_bits).1
}

/// Replace one group's membership in an order-indexed summary. This is the
/// BTree equivalent of Linux's xarray erase/insert update.
pub fn replace_order_index(
    index: &mut alloc::collections::BTreeMap<u8, alloc::collections::BTreeSet<u32>>,
    group: u32,
    old: Option<u8>,
    new: Option<u8>,
) {
    if let Some(order) = old {
        let empty = if let Some(groups) = index.get_mut(&order) {
            groups.remove(&group);
            groups.is_empty()
        } else { false };
        if empty { index.remove(&order); }
    }
    if let Some(order) = new {
        index.entry(order).or_default().insert(group);
    }
}

/// The group the scan STARTS at.
///
/// The plain order starts at the caller's locality hint and walks forward, so
/// a file's blocks stay near its inode. Free-space order starts at the group
/// with the most free blocks instead, which is the group most likely to satisfy
/// the request without the walk touching every full group before it — the cost
/// the option exists to remove. Either way the walk continues around every
/// group, so the answer is the same whenever any group has a free block; only
/// how quickly it is reached, and how the file is laid out, differ.
///
/// A `freest` group with nothing free is not preferred: on a filesystem with no
/// free space at all it would only move the futile scan's starting point.
/// # C: O(1)
pub fn scan_start(hint: u32, groups: u32, optimize: bool, freest: Option<(u32, u64)>) -> u32 {
    if groups == 0 { return 0; }
    if optimize {
        if let Some((g, free)) = freest {
            if free > 0 && g < groups { return g; }
        }
    }
    hint % groups
}

/// Select a group from the maintained largest-free-order index. Linux's
/// optimized mballoc scan walks its group-order xarray rather than rebuilding
/// a free-space ranking from every descriptor for each request. The bitmap
/// remains the allocation authority; this is only a starting-point hint.
/// # C: O(log N_groups)
pub fn indexed_freest_group(
    index: &alloc::collections::BTreeMap<u8, alloc::collections::BTreeSet<u32>>,
    groups: u32,
) -> Option<(u32, u64)> {
    if groups == 0 { return None; }
    index.iter().rev().find_map(|(&order, candidates)| {
        candidates.iter().find(|&&group| group < groups)
            .map(|&group| (group, 1u64 << u32::from(order)))
    })
}

/// Return groups selected by Linux's order indexes, starting at the locality
/// hint and wrapping once. Duplicate groups across criteria are returned once.
/// The indexes are only candidate summaries; callers must validate each group
/// against the canonical bitmap before committing an allocation.
/// # C: O(N_indexed_groups)
pub fn indexed_candidates(
    largest: &alloc::collections::BTreeMap<u8, alloc::collections::BTreeSet<u32>>,
    average: &alloc::collections::BTreeMap<u8, alloc::collections::BTreeSet<u32>>,
    groups: u32, count: u32, hint: u32, best_avail: bool, order2_req: u32,
    max_trim: u32,
) -> alloc::vec::Vec<u32> {
    if groups == 0 || count == 0 { return alloc::vec::Vec::new(); }
    let mut out = alloc::vec::Vec::new();
    let mut seen = alloc::collections::BTreeSet::new();
    let mut append = |index: &alloc::collections::BTreeMap<u8, alloc::collections::BTreeSet<u32>>, min: u8| {
        for (_, candidates) in index.range(min..) {
            for &group in candidates.range(hint..groups).chain(candidates.range(..hint)) {
                if seen.insert(group) { out.push(group); }
            }
        }
    };
    if order2_eligible(count, order2_req) {
        append(largest, count.ilog2() as u8);
    }
    for goal in best_available_goals(count, best_avail, max_trim) {
        append(average, fragment_order_for_len(goal));
    }
    out
}

/// Compose Linux's optimized group walk: a locality-preserving linear prefix,
/// indexed candidates, then every remaining group exactly once. Index entries
/// are summaries only; the caller still validates the canonical bitmap.
/// # C: O(N_groups + N_indexed_groups)
pub fn optimized_group_order(groups: u32, start: u32, linear_limit: u32,
    indexed: &[u32]) -> alloc::vec::Vec<u32> {
    if groups == 0 { return alloc::vec::Vec::new(); }
    let start = start % groups;
    let linear = linear_limit.min(groups);
    let mut out = alloc::vec::Vec::with_capacity(groups as usize);
    let mut seen = alloc::collections::BTreeSet::new();
    for off in 0..linear {
        let group = (start + off) % groups;
        seen.insert(group);
        out.push(group);
    }
    for &group in indexed {
        if group < groups && seen.insert(group) { out.push(group); }
    }
    for off in linear..groups {
        let group = (start + off) % groups;
        if seen.insert(group) { out.push(group); }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small filesystem keeps the plain walk; a large one does not. The
    /// threshold is where a linear scan of full groups starts to dominate.
    #[test]
    fn the_default_follows_the_filesystems_size() {
        assert!(!optimize_scan_default(1));
        assert!(!optimize_scan_default(LINEAR_SCAN_THRESHOLD - 1));
        assert!(optimize_scan_default(LINEAR_SCAN_THRESHOLD));
        assert!(optimize_scan_default(1024));
    }

    /// Plain order starts where the caller asked, which is what keeps a file's
    /// blocks near its inode.
    #[test]
    fn the_plain_order_starts_at_the_locality_hint() {
        assert_eq!(scan_start(3, 8, false, Some((7, 1000))), 3);
        assert_eq!(scan_start(11, 8, false, None), 3, "the hint wraps");
    }

    /// Free-space order starts at the emptiest group instead — the option's
    /// entire observable effect.
    #[test]
    fn free_space_order_starts_at_the_emptiest_group() {
        assert_eq!(scan_start(3, 8, true, Some((6, 5000))), 6);
    }

    /// An emptiest group with nothing in it is not a better place to start
    /// than the hint: on a full filesystem both scans fail, and the hint at
    /// least keeps the locality.
    #[test]
    fn a_full_filesystem_keeps_the_hint() {
        assert_eq!(scan_start(3, 8, true, Some((6, 0))), 3);
        assert_eq!(scan_start(3, 8, true, None), 3);
    }

    /// A group number outside the filesystem is refused rather than used —
    /// the scan must start somewhere that exists.
    #[test]
    fn a_group_outside_the_filesystem_is_not_a_start() {
        assert_eq!(scan_start(3, 8, true, Some((9, 5000))), 3);
        assert_eq!(scan_start(3, 0, true, Some((0, 5000))), 0);
    }

    #[test]
    fn indexed_freest_group_uses_the_largest_available_order() {
        let mut index = alloc::collections::BTreeMap::new();
        index.insert(2, alloc::collections::BTreeSet::from([1, 7]));
        index.insert(4, alloc::collections::BTreeSet::from([9, 3]));
        assert_eq!(indexed_freest_group(&index, 8), Some((3, 16)));
        assert_eq!(indexed_freest_group(&index, 3), Some((1, 4)));
        assert_eq!(indexed_freest_group(&index, 0), None);
    }

    #[test]
    fn largest_free_order_tracks_the_buddy_summary() {
        assert_eq!(largest_free_order(&[0b1111_0000], 8), Some(2));
        assert_eq!(largest_free_order(&[0b1111_1111], 8), None);
        assert_eq!(largest_free_order(&[0], 3), Some(1));
    }

    #[test]
    fn average_fragment_order_matches_linux_buckets() {
        assert_eq!(average_fragment_order(&[0], 8), Some(2));
        assert_eq!(average_fragment_order(&[0b1111_0000], 8), Some(1));
        assert_eq!(average_fragment_order(&[0b1010_1010], 8), Some(0));
        assert_eq!(average_fragment_order(&[0xff], 8), None);
    }

    #[test]
    fn fragment_order_matches_reference_fls_minus_two() {
        assert_eq!(fragment_order_for_len(0), 0);
        assert_eq!(fragment_order_for_len(1), 0);
        assert_eq!(fragment_order_for_len(2), 0);
        assert_eq!(fragment_order_for_len(3), 0);
        assert_eq!(fragment_order_for_len(4), 1);
        assert_eq!(fragment_order_for_len(7), 1);
        assert_eq!(fragment_order_for_len(8), 2);
    }

    #[test]
    fn best_available_trims_only_the_scan_goal() {
        assert_eq!(best_available_goal_len(100, 1), Some(32));
        assert_eq!(best_available_goal_len(100, 2), Some(16));
        assert_eq!(best_available_goal_len(100, 3), Some(8));
        assert_eq!(best_available_goal_len(3, 1), Some(1));
        assert_eq!(best_available_goal_len(0, 1), None);
    }

    #[test]
    fn best_available_goal_list_obeys_the_live_ceiling() {
        assert_eq!(best_available_goals(100, true, 0), alloc::vec![100]);
        assert_eq!(best_available_goals(100, true, 2), alloc::vec![100, 32, 16]);
        assert_eq!(best_available_goals(3, true, 64), alloc::vec![3, 1]);
        assert_eq!(best_available_goals(100, false, 64), alloc::vec![100]);
    }

    #[test]
    fn replacing_an_order_removes_stale_membership() {
        let mut index = alloc::collections::BTreeMap::new();
        replace_order_index(&mut index, 3, None, Some(1));
        replace_order_index(&mut index, 3, Some(1), Some(4));
        assert!(!index.get(&1).is_some_and(|groups| groups.contains(&3)));
        assert_eq!(index.get(&4).map(|groups| groups.iter().copied().collect::<alloc::vec::Vec<_>>()), Some(alloc::vec![3]));
        replace_order_index(&mut index, 3, Some(4), None);
        assert!(index.is_empty());
    }

    #[test]
    fn indexed_candidates_are_locality_ordered_and_deduplicated() {
        let mut largest = alloc::collections::BTreeMap::new();
        largest.insert(2, alloc::collections::BTreeSet::from([1, 5]));
        let mut average = alloc::collections::BTreeMap::new();
        average.insert(1, alloc::collections::BTreeSet::from([2, 5, 7]));
        assert_eq!(indexed_candidates(&largest, &average, 8, 4, 5, true, 2, 3),
            alloc::vec![5, 1, 7, 2]);
    }

    #[test]
    fn order2_threshold_uses_fls_request_length() {
        assert!(order2_eligible(2, 2));
        assert!(!order2_eligible(2, 3));
        assert!(order2_eligible(4, 3));
        assert!(!order2_eligible(3, 2));
        assert!(!order2_eligible(1, 0));
    }

    #[test]
    fn optimized_order_puts_the_linear_prefix_before_indexes() {
        assert_eq!(optimized_group_order(6, 4, 2, &[1, 5, 2]),
            alloc::vec![4, 5, 1, 2, 0, 3]);
        assert_eq!(optimized_group_order(4, 1, 0, &[3]), alloc::vec![3, 1, 2, 0]);
        assert_eq!(optimized_group_order(3, 2, u32::MAX, &[1]), alloc::vec![2, 0, 1]);
    }
}
