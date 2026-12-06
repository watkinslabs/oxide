//! Disjoint half-open intervals shared by physical and logical reservation owners.
use alloc::{collections::BTreeMap, vec::Vec};
use core::ops::Range;

#[derive(Default)]
pub(crate) struct Intervals(pub(crate) BTreeMap<u64, u64>);

impl Intervals {
    /// Test interval membership. # C: O(log N)
    pub(crate) fn contains(&self, block: u64) -> bool {
        self.0.range(..=block).next_back().is_some_and(|(_, &end)| block < end)
    }

    /// Whether one canonical interval owns the complete half-open range. # C: O(log N)
    pub(crate) fn covers(&self, range: Range<u64>) -> bool {
        if range.is_empty() { return true; }
        self.0.range(..=range.start).next_back()
            .is_some_and(|(_, &end)| end >= range.end)
    }

    /// Borrow overlapping intervals without allocating. # C: O(log N + K) iteration
    pub(crate) fn iter_overlaps(&self, range: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let first = if range.is_empty() { range.end } else {
            self.0.range(..=range.start).next_back()
                .filter(|(_, &end)| end > range.start).map_or(range.start, |(&start, _)| start)
        };
        self.0.range(first..range.end).map(|(&start, &end)| start..end)
    }

    /// Collect overlapping intervals for mutation. # C: O(log N + K)
    pub(crate) fn overlaps(&self, range: Range<u64>) -> Vec<Range<u64>> {
        self.iter_overlaps(range).collect()
    }

    /// Merge an interval and its adjacent neighbors. # C: O((K + 1) log N)
    pub(crate) fn insert(&mut self, range: Range<u64>) {
        if range.is_empty() { return; }
        let mut merged = range.clone();
        for r in self.overlaps(range.start.saturating_sub(1)..range.end.saturating_add(1)) {
            self.0.remove(&r.start);
            merged.start = merged.start.min(r.start);
            merged.end = merged.end.max(r.end);
        }
        self.0.insert(merged.start, merged.end);
    }

    /// Remove a suffix without allocating replacement intervals. # C: O(K log N)
    pub(crate) fn truncate_from(&mut self, start: u64) -> u64 {
        let mut removed = 0;
        while let Some(mut entry) = self.0.last_entry() {
            let lo = *entry.key();
            let end = *entry.get();
            if end <= start { break; }
            removed += end - lo.max(start);
            if lo < start { *entry.get_mut() = start; break; }
            entry.remove_entry();
        }
        removed
    }

    /// Remove a subrange, retaining the unaffected ends. # C: O((K + 1) log N)
    pub(crate) fn remove(&mut self, range: Range<u64>) -> Vec<Range<u64>> {
        let mut removed = Vec::new();
        for r in self.overlaps(range.clone()) {
            self.0.remove(&r.start);
            if r.start < range.start { self.0.insert(r.start, range.start); }
            if range.end < r.end { self.0.insert(range.end, r.end); }
            removed.push(r.start.max(range.start)..r.end.min(range.end));
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::Intervals;

    #[test]
    fn canonical_interval_covers_only_its_complete_range() {
        let mut intervals = Intervals::default();
        intervals.insert(10..20);
        intervals.insert(20..30);

        assert!(intervals.covers(10..30));
        assert!(intervals.covers(12..29));
        assert!(intervals.covers(30..30));
        assert!(!intervals.covers(9..10));
        assert!(!intervals.covers(29..31));
    }

    #[test]
    fn coverage_does_not_cross_a_gap() {
        let mut intervals = Intervals::default();
        intervals.insert(10..20);
        intervals.insert(21..30);

        assert!(!intervals.covers(10..30));
        assert!(!intervals.covers(19..22));
    }
}
