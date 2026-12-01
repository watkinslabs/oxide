use alloc::vec::Vec;
use crate::Mount;
use super::locality_cpu;

/// One contiguous tail reserved for any small regular-file allocation in a
/// block group. Unlike an inode PA it has no logical owner. # C: O(1)
pub(crate) struct GroupPrealloc {
    pub(crate) blocks: Vec<u64>,
    /// Prefix owned by an allocation context until its bitmap claim settles.
    /// Linux keeps the PA indexed during that interval and adjusts its free
    /// count from ext4_mb_release_context().
    pub(crate) reserved: u32,
}

const GROUP_PREALLOC_LIST_LIMIT: usize = 8;
const GROUP_PREALLOC_ORDER_BUCKETS: u8 = 10;

/// Linux indexes locality PAs by `fls(request_len) - 1`, then searches that
/// bucket and larger buckets. Keep the same bounded order domain rather than
/// merging unrelated request sizes into one list.
pub(crate) fn group_prealloc_order(blocks: u32) -> u8 {
    if blocks <= 1 { return 0; }
    (u32::BITS - 1 - blocks.leading_zeros())
        .min(u32::from(GROUP_PREALLOC_ORDER_BUCKETS - 1)) as u8
}

pub(super) fn group_prealloc_reserve_blocks(want: u32, cluster_ratio: u32) -> u32 {
    want.div_ceil(cluster_ratio).saturating_mul(cluster_ratio)
}

/// Keep the locality PA list bounded like Linux's per-order list. It is
/// allowed to grow to eight entries; the ninth insertion trims the bucket
/// back to five, retaining the largest free reservations. This hysteresis is
/// deliberate: trimming on every insertion would make the list churn, while
/// retaining eight after overflow would change Linux's reclaim pressure. # C: O(N log N)
pub(crate) fn trim_group_preallocations(entries: &mut Vec<GroupPrealloc>) -> Vec<GroupPrealloc> {
    if entries.len() <= GROUP_PREALLOC_LIST_LIMIT { return Vec::new(); }
    let mut busy = Vec::new();
    let mut free = Vec::new();
    for pa in entries.drain(..) {
        if pa.reserved != 0 { busy.push(pa); } else { free.push(pa); }
    }
    free.sort_unstable_by(|left, right| right.blocks.len().cmp(&left.blocks.len()));
    let removed = free.split_off(5usize.saturating_sub(busy.len()).min(free.len()));
    entries.extend(busy);
    entries.extend(free);
    removed
}

pub(super) fn reinsert_group_preallocs(
    map: &mut alloc::collections::BTreeMap<(usize, u32, u8), Vec<GroupPrealloc>>,
    cpu: usize,
    group: u32,
    pas: Vec<GroupPrealloc>,
) {
    for pa in pas {
        let available = pa.blocks.len().saturating_sub(pa.reserved as usize) as u32;
        let new_order = group_prealloc_order(available);
        let entries = map.entry((cpu, group, new_order)).or_default();
        entries.push(pa);
        // Reindexing transfers existing ownership; it must never discard an
        // allocated PA. Fresh insertion owns bounded-list reclaim.
    }
}

pub(super) fn select_group_pa<'a>(entries: &'a [GroupPrealloc], want: u32, goal: u64,
    cluster_ratio: u32)
    -> Option<&'a GroupPrealloc>
{
    let reserve = group_prealloc_reserve_blocks(want, cluster_ratio) as usize;
    entries.iter()
        .filter(|pa| pa.blocks.len().saturating_sub(pa.reserved as usize) >= reserve
            && !pa.blocks.is_empty())
        .min_by_key(|pa| pa.blocks[pa.reserved as usize].abs_diff(goal))
}

/// Remove one exact physical block from a locality bucket while preserving
/// contiguity of every remaining reservation. Group PAs normally consume from
/// the front like Linux; splitting also keeps the ownership invariant safe if
/// a caller presents an interior block. Kept pure for focused tests.
pub(super) fn consume_group_prealloc_block(entries: &mut Vec<GroupPrealloc>, phys: u64,
    cluster_ratio: u32) -> bool {
    let Some(pa_idx) = entries.iter().position(|pa| pa.blocks.binary_search(&phys).is_ok()) else {
        return false;
    };
    let block_idx = entries[pa_idx].blocks.binary_search(&phys).unwrap();
    let reserved = entries[pa_idx].reserved as usize;
    if reserved != 0 && block_idx >= reserved { return false; }
    let origin = entries[pa_idx].blocks[0];
    let cluster = phys.saturating_sub(origin) / u64::from(cluster_ratio);
    let first = entries[pa_idx].blocks.iter().position(|block|
        block.saturating_sub(origin) / u64::from(cluster_ratio) == cluster).unwrap();
    let end = entries[pa_idx].blocks.iter().rposition(|block|
        block.saturating_sub(origin) / u64::from(cluster_ratio) == cluster).unwrap() + 1;
    let pa = entries.remove(pa_idx);
    let prefix = pa.blocks[..first].to_vec();
    let suffix = pa.blocks[end..].to_vec();
    if !suffix.is_empty() {
        entries.insert(pa_idx, GroupPrealloc { blocks: suffix,
            reserved: reserved.saturating_sub(end) as u32 });
    }
    if !prefix.is_empty() {
        entries.insert(pa_idx, GroupPrealloc { blocks: prefix,
            reserved: reserved.min(first) as u32 });
    }
    true
}

/// Release this exact claim without making a different busy block available.
/// # C: O(PAs + one PA length)
pub(super) fn release_group_prealloc_reservation(entries: &mut Vec<GroupPrealloc>, phys: u64) -> bool {
    finish_group_claim(entries, phys, false)
}

fn finish_group_claim(entries: &mut Vec<GroupPrealloc>, phys: u64, consume: bool) -> bool {
    let Some(pa_idx) = entries.iter().position(|pa| pa.blocks.iter().any(|&block| block == phys)) else {
        return false;
    };
    let block_idx = entries[pa_idx].blocks.iter().position(|&block| block == phys).unwrap();
    let old_reserved = entries[pa_idx].reserved as usize;
    if (!consume && old_reserved == 0) || (old_reserved != 0 && block_idx >= old_reserved) {
        return false;
    }
    let mut suffix = entries[pa_idx].blocks.split_off(block_idx + 1);
    entries[pa_idx].blocks.pop();
    let remaining_reserved = old_reserved.saturating_sub(1);
    let prefix_reserved = remaining_reserved.min(block_idx);
    entries[pa_idx].reserved = prefix_reserved as u32;
    let suffix_reserved = remaining_reserved.saturating_sub(prefix_reserved) as u32;
    // A released block before another busy claim cannot join that claim's
    // prefix. Keep a separate free segment; if the suffix is free, coalesce it.
    if !consume && suffix_reserved == 0 { suffix.insert(0, phys); }
    if !suffix.is_empty() {
        entries.insert(pa_idx + 1, GroupPrealloc { blocks: suffix, reserved: suffix_reserved });
    }
    if !consume && suffix_reserved != 0 {
        entries.insert(pa_idx + 1, GroupPrealloc { blocks: alloc::vec![phys], reserved: 0 });
    }
    if entries[pa_idx].blocks.is_empty() { entries.remove(pa_idx); }
    true
}

impl Mount {
    /// Return the nearest usable locality PA and its actual group owner.
    /// Linux searches every PA in the current CPU's locality lists; the goal
    /// only ranks candidates and must not restrict the search to one hinted
    /// group. # C: O(N PAs)
    pub(crate) fn peek_group_prealloc_owner(&self, want: u32, goal: u64)
        -> Option<(usize, u32, Vec<u64>, Vec<u64>)>
    {
        let cpu = locality_cpu();
        if want == 0 { return Some((cpu, 0, Vec::new(), Vec::new())); }
        let reserve = group_prealloc_reserve_blocks(want, self.sb.cluster_ratio);
        let first_order = group_prealloc_order(want);
        let mut s = self.state.lock();
        let mut best: Option<(u64, u32, u8, Vec<u64>)> = None;
        for order in first_order..GROUP_PREALLOC_ORDER_BUCKETS {
            for (&(_, group, _), pas) in s.group_prealloc.iter()
                .filter(|(&(owner, _, bucket), _)| owner == cpu && bucket == order)
            {
                if let Some(pa) = select_group_pa(pas, want, goal, self.sb.cluster_ratio) {
                    let distance = pa.blocks[pa.reserved as usize].abs_diff(goal);
                    if best.as_ref().is_none_or(|(old, _, _, _)| distance < *old) {
                        let start = pa.reserved as usize;
                        best = Some((distance, group, order,
                            pa.blocks[start..start + want as usize].to_vec()));
                    }
                }
            }
        }
        let Some((_, group, order, blocks)) = best else { return None; };

        // Keep the PA indexed while the durable bitmap claim is in flight.
        // This is Linux's ext4_mb_use_group_pa()/ext4_mb_release_context()
        // lifetime: only the free count changes after the claim result.
        let key = (cpu, group, order);
        let mut entries = s.group_prealloc.remove(&key).unwrap_or_default();
        if let Some(index) = entries.iter().position(|pa| {
            let start = pa.reserved as usize;
            pa.blocks.get(start..start + blocks.len()) == Some(blocks.as_slice())
        }) {
            entries[index].reserved = entries[index].reserved
                .saturating_add(reserve);
            let start = entries[index].reserved.saturating_sub(reserve) as usize;
            let reserved = entries[index].blocks[start..start + reserve as usize].to_vec();
            reinsert_group_preallocs(&mut s.group_prealloc, cpu, group, entries);
            return Some((cpu, group, blocks, reserved));
        }
        // The selected PA disappeared only if the in-memory reservation was
        // malformed. Restore the bucket and make the caller fall back to a
        // fresh bitmap allocation rather than handing out an unowned block.
        reinsert_group_preallocs(&mut s.group_prealloc, cpu, group, entries);
        None
    }

    /// Retire the exact physical block selected from the CPU-local PA list.
    /// Selection may choose the closest of several reservations, so removing
    /// an arbitrary eligible prefix would leave the claimed block reserved in
    /// memory and retire a different block that was never consumed.
    /// # C: O(N PAs)
    pub(crate) fn consume_group_prealloc_on_cpu(&self, cpu: usize, group: u32, phys: u64) -> bool {
        let mut s = self.state.lock();
        for order in 0..GROUP_PREALLOC_ORDER_BUCKETS {
            let key = (cpu, group, order);
            let Some(mut pas) = s.group_prealloc.remove(&key) else { continue; };
            if !consume_group_prealloc_block(&mut pas, phys, self.sb.cluster_ratio) {
                s.group_prealloc.insert(key, pas);
                continue;
            }
            // Linux's ext4_mb_release_context() removes a consumed group PA
            // from its old free-length list and inserts every surviving tail
            // into the bucket for its current pa_free length. Keeping a tail
            // under the original request bucket makes the locality index lie
            // about its size and defeats the bounded-list trim policy.
            reinsert_group_preallocs(&mut s.group_prealloc, cpu, group, pas);
            return true;
        }
        false
    }

    /// Keep a locality tail on the CPU-local list selected by the allocation
    /// context.  The caller must pass the CPU sampled before a blocking
    /// allocation, matching Linux's `raw_cpu_ptr(s_locality_groups)` lifetime.
    /// # C: O(N)
    #[cfg(test)]
    pub(crate) fn add_group_prealloc_on_cpu(&self, cpu: usize, group: u32, request: u32, blocks: Vec<u64>) {
        if blocks.is_empty() { return; }
        let mut s = self.state.lock();
        let order = group_prealloc_order(request);
        let entries = s.group_prealloc.entry((cpu, group, order)).or_default();
        entries.push(GroupPrealloc { blocks, reserved: 0 });
        let removed = trim_group_preallocations(entries);
        drop(s);
        if !removed.is_empty() {
            let key = (cpu, group, order);
            let _ = self.free_removed_group_prealloc(
                removed.into_iter().map(|pa| (key, pa)).collect());
        }
        self.invalidate_group_summaries([group]);
    }

    /// Restore a locality PA prefix after its allocation context was aborted.
    /// Linux keeps the PA intact until the bitmap claim succeeds; every
    /// uncommitted block must therefore return as one canonical reservation.
    /// # C: O(N PAs)
    pub(crate) fn restore_group_prealloc_on_cpu(
        &self, cpu: usize, group: u32, blocks: Vec<u64>,
    ) {
        if blocks.is_empty() { return; }
        let mut remaining = blocks;
        let mut s = self.state.lock();
        for order in 0..GROUP_PREALLOC_ORDER_BUCKETS {
            let key = (cpu, group, order);
            let Some(mut pas) = s.group_prealloc.remove(&key) else { continue; };
            let mut missing = Vec::new();
            for block in remaining {
                if !release_group_prealloc_reservation(&mut pas, block) {
                    missing.push(block);
                }
            }
            reinsert_group_preallocs(&mut s.group_prealloc, cpu, group, pas);
            remaining = missing;
            if remaining.is_empty() { break; }
        }
        drop(s);
        // Missing entries were already consumed into durable allocation.
        // Only still-indexed busy reservations can be restored; recreating
        // a consumed entry could resurrect a transaction-pending free.

    }
}
