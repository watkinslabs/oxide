pub(super) fn find_contiguous_run(bitmap: &[u8], max_bits: u32, count: u32, first_phys: u64,
                       stripe: Option<u32>) -> Option<u32> {
    if count == 0 || count > max_bits { return None; }
    // ext4_mb_measure_extent() does not scan an unbounded number of free
    // extents.  Linux accepts the best candidate after these limits: larger
    // candidates need fewer samples, while unsatisfied candidates get more
    // chances to find a run that can satisfy the request.
    const MAX_TO_SCAN: u32 = 200;
    const MIN_TO_SCAN: u32 = 10;
    let mut best_aligned: Option<(u32, u32)> = None;
    let mut best_any: Option<(u32, u32)> = None;
    let mut found = 0u32;
    let mut run_start = 0;
    let mut run_len = 0;
    let mut consider = |start: u32, len: u32| -> bool {
        if len < count { return false; }
        found += 1;
        let candidate = start;
        let replace = |best: &mut Option<(u32, u32)>| {
            if best.is_none_or(|(old_len, old_start)|
                len < old_len || (len == old_len && candidate < old_start)) {
                *best = Some((len, candidate));
            }
        };
        replace(&mut best_any);
        if let Some(width) = stripe.filter(|width| *width > 1) {
            let misalignment = (first_phys + u64::from(start)) % u64::from(width);
            let aligned = start + if misalignment == 0 { 0 } else {
                width - misalignment as u32
            };
            if aligned.saturating_add(count) <= start.saturating_add(len) {
                let aligned_len = len - (aligned - start);
                if best_aligned.is_none_or(|(old_len, old_start)|
                    aligned_len < old_len || (aligned_len == old_len && aligned < old_start)) {
                    best_aligned = Some((aligned_len, aligned));
                }
            }
        }
        // An exact extent is Linux's immediate winner.  For an aligned
        // request, an exactly-sized aligned subrange is equally definitive.
        let aligned_exact = best_aligned.is_some_and(|(aligned_len, _)| aligned_len == count);
        if len == count || aligned_exact {
            return true;
        }
        let satisfied = best_aligned.map_or(len >= count, |(available, _)| available >= count);
        if (satisfied && found >= MIN_TO_SCAN) || (!satisfied && found >= MAX_TO_SCAN) {
            return true;
        }
        false
    };
    for bit in 0..=max_bits {
        if bit < max_bits && bitmap[bit as usize >> 3] & (1u8 << (bit & 7)) == 0 {
            if run_len == 0 { run_start = bit; }
            run_len += 1;
            continue;
        }
        let should_stop = if run_len != 0 { consider(run_start, run_len) } else { false };
        run_len = 0;
        if should_stop { break; }
    }
    if let Some((_, start)) = best_aligned { return Some(start); }
    best_any.map(|(_, start)| start)
}

/// Longest free run in this group, capped at `want`, for a request that no
/// single run can satisfy.
///
/// The reference keeps the biggest extent it saw and uses it when nothing
/// reaches the requested length -- "if the request isn't satisfied, any found
/// extent larger than previous best one is better". The length asked for is a
/// maximum; refusing the whole write because no one run reaches it reports a
/// full filesystem while the space is merely fragmented. Taking the LARGEST
/// available run rather than an arbitrary fraction is what keeps the resulting
/// file from being shattered into minimum-sized extents.
/// # C: O(max_bits)
pub(super) fn find_longest_run(bitmap: &[u8], max_bits: u32, want: u32) -> Option<(u32, u32)> {
    if want == 0 { return None; }
    let mut best: Option<(u32, u32)> = None;
    let mut run_start = 0u32;
    let mut run_len = 0u32;
    let close = |start: u32, len: u32, best: &mut Option<(u32, u32)>| {
        if len == 0 { return; }
        let take = len.min(want);
        if best.is_none_or(|(best_len, _)| take > best_len) { *best = Some((take, start)); }
    };
    for bit in 0..=max_bits {
        if bit < max_bits && bitmap[bit as usize >> 3] & (1u8 << (bit & 7)) == 0 {
            if run_len == 0 { run_start = bit; }
            run_len += 1;
            continue;
        }
        close(run_start, run_len, &mut best);
        run_len = 0;
        if best.is_some_and(|(len, _)| len == want) { break; }
    }
    best.map(|(len, start)| (start, len))
}

/// Fast Linux `TRY_GOAL` check: accept the exact physical goal when the
/// complete request is free there; otherwise the caller falls through to the
/// normal bounded candidate scan. # C: O(request)
pub(super) fn find_goal_run(bitmap: &[u8], max_bits: u32, count: u32, first_phys: u64,
                 goal: u32, stripe: u32) -> Option<u32> {
    if count == 0 || goal.checked_add(count)? > max_bits { return None; }
    if count == stripe && stripe > 1
        && (first_phys + u64::from(goal)) % u64::from(stripe) != 0 { return None; }
    for bit in goal..goal + count {
        if bitmap[bit as usize >> 3] & (1u8 << (bit & 7)) != 0 { return None; }
    }
    Some(goal)
}

/// Scan `bitmap` for the first 0 bit in `[0, max_bits)`. Returns
/// the bit index, or None when every covered bit is already set.
/// # C: O(max_bits / 8)
pub fn find_first_clear(bitmap: &[u8], max_bits: u32) -> Option<usize> {
    let max = max_bits as usize;
    let full_bytes = max / 8;
    for (i, &b) in bitmap.iter().take(full_bytes).enumerate() {
        if b != 0xFF {
            for bit in 0..8 {
                if (b & (1 << bit)) == 0 { return Some(i * 8 + bit); }
            }
        }
    }
    let tail_bits = max % 8;
    if tail_bits > 0 && full_bytes < bitmap.len() {
        let b = bitmap[full_bytes];
        for bit in 0..tail_bits {
            if (b & (1 << bit)) == 0 { return Some(full_bytes * 8 + bit); }
        }
    }
    None
}
