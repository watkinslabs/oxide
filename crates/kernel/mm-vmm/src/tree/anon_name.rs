use alloc::sync::Arc;
use alloc::vec::Vec;
use hal::UserVirtAddr;

use crate::{Error, VmaBacking};
use super::VmaTree;

impl VmaTree {
    /// Set one Linux anonymous-VMA name across a fully mapped range. The
    /// operation validates every VMA before changing any, then splits and
    /// re-merges exactly at the requested boundaries.
    /// # C: O(K log N)
    pub fn set_anon_name_range(&mut self, start: UserVirtAddr, end: UserVirtAddr,
                               name: Option<Arc<str>>) -> Result<(), Error> {
        if start.as_u64() >= end.as_u64() { return Err(Error::Inval); }
        let mut cursor = start.as_u64();
        for (_, v) in self.overlapping(start, end) {
            if v.end.as_u64() <= cursor { continue; }
            if v.start.as_u64() > cursor { return Err(Error::NoMem); }
            if !matches!(v.backing, VmaBacking::Anonymous) { return Err(Error::Access); }
            cursor = v.end.as_u64();
            if cursor >= end.as_u64() { break; }
        }
        if cursor < end.as_u64() { return Err(Error::NoMem); }
        let keys: Vec<UserVirtAddr> = self.overlapping(start, end)
            .filter_map(|(k, v)| (v.end.as_u64() > start.as_u64()).then_some(*k)).collect();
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
            mid.anon_name = name.as_ref().map(Arc::clone);
            let mid_key = mid.start;
            self.map_put(mid_key, mid);
            if e < ve {
                let right = v.clone_subrange(UserVirtAddr::new(e).expect("validated VMA boundary"), v.end);
                self.map_put(right.start, right);
            }
            crate::vm_ops::vma_closed(&v);
            self.merge_neighbors(mid_key);
        }
        self.publish();
        Ok(())
    }
}
