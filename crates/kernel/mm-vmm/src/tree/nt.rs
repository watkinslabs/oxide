use alloc::vec::Vec;
use hal::UserVirtAddr;

use crate::vma::Vma;
use super::VmaTree;

impl VmaTree {
    /// Apply `edit` to the part of every VMA inside `[start, end)`, splitting
    /// exactly at the boundaries and re-merging after. Holes are skipped; the
    /// NT callers have already checked coverage under the same guard.
    /// # C: O(K log N)
    pub(crate) fn edit_range(&mut self, start: UserVirtAddr, end: UserVirtAddr, mut edit: impl FnMut(&mut Vma)) {
        if start.as_u64() >= end.as_u64() { return; }
        let keys: Vec<UserVirtAddr> = self.overlapping(start, end)
            .filter_map(|(k, v)| (v.end.as_u64() > start.as_u64()).then_some(*k)).collect();
        let mut mids: Vec<UserVirtAddr> = Vec::new();
        for k in keys {
            let Some(v) = self.map_take(&k) else { continue };
            let (vs, ve) = (v.start.as_u64(), v.end.as_u64());
            let (s, e) = (start.as_u64().max(vs), end.as_u64().min(ve));
            if vs < s {
                let left = v.clone_subrange(v.start, UserVirtAddr::new(s).expect("validated VMA boundary"));
                self.map_put(left.start, left);
            }
            let mut mid = v.clone_subrange(UserVirtAddr::new(s).expect("validated VMA boundary"),
                                             UserVirtAddr::new(e).expect("validated VMA boundary"));
            edit(&mut mid);
            let mid_key = mid.start;
            self.map_put(mid_key, mid);
            if e < ve {
                let right = v.clone_subrange(UserVirtAddr::new(e).expect("validated VMA boundary"), v.end);
                self.map_put(right.start, right);
            }
            // Linux `__split_vma` opens the new VMAs before the original closes.
            crate::vm_ops::vma_closed(&v);
            if mids.try_reserve(1).is_ok() { mids.push(mid_key); }
        }
        // Merge only after every fragment carries its new state, so a merge
        // never joins a fragment still holding the state being replaced.
        for key in mids { if self.map.contains_key(&key) { self.merge_neighbors(key); } }
        self.publish();
    }
}
