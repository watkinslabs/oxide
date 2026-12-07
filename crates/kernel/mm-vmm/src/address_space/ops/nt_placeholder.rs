//! Windows placeholder regions: reserved address space a later allocation or
//! view replaces whole, which a release can return to and adjacent ones can
//! coalesce. A free placeholder never holds a page (commit and faults are
//! refused), so turning one into, or out of, a mapping changes VMAs only.
use super::*;
use crate::vma::{NtProtect, VmaProt};

/// Placeholder bits a returned range carries.
const FREE: VmaFlags = VmaFlags::NT_RESERVED.union(VmaFlags::NT_FREE_PLACEHOLDER).union(VmaFlags::NT_PLACEHOLDER);

/// Whether `[start, end)` is exactly one free placeholder region: every VMA
/// covering it is free and based at `start`, they tile it, and the region
/// ends at `end`. # C: O(K + log N)
pub(crate) fn free_placeholder_exact(tree: &VmaTree, start: UserVirtAddr, end: UserVirtAddr) -> bool {
    let mut cursor = start;
    for (_, v) in tree.map.range(start..) {
        if v.start != cursor { break; }
        let member = v.flags.contains(VmaFlags::NT_FREE_PLACEHOLDER) && v.mapping_origin == Some(start);
        if cursor == end { return !member; }
        if !member || v.end > end { return false; }
        cursor = v.end;
    }
    cursor == end
}

impl AddressSpace {
    /// Return `[start, end)` of the allocation reaching to `region_end` to a
    /// free placeholder of its own, based at `start`; the remainder after it
    /// becomes an allocation based at `end`. Protection drops to none first;
    /// the caller discards the frames through the page-table owner after.
    /// # C: O(K log N + pages)
    pub fn nt_preserve_placeholder(&self, start: UserVirtAddr, end: UserVirtAddr, region_end: UserVirtAddr,
        nt: NtProtect) -> KResult<()> {
        if start >= end || end > region_end { return Err(Error::Inval); }
        let mut tree = self.vmas.write();
        let origin = tree.find_containing(start).ok_or(Error::Inval)?.mapping_origin;
        self.protect_locked(&mut tree, start, end, VmaProt::empty(), false, &mut |_, _| Ok(()), &mut |v| v.pkey, |_| {})?;
        tree.edit_range(start, end, |v| {
            v.flags.insert(FREE);
            v.flags.remove(VmaFlags::NT_WRITE_WATCH);
            v.nt_protect = nt;
            v.mapping_origin = Some(start);
        });
        if end < region_end {
            tree.edit_range(end, region_end, |v| if v.mapping_origin == origin { v.mapping_origin = Some(end); });
        }
        Ok(())
    }

    /// Join the free placeholders tiling `[start, end)` into one based at
    /// `start`. Refused unless at least two abutting free placeholder regions
    /// cover the range exactly. # C: O(K log N)
    pub fn nt_coalesce_placeholders(&self, start: UserVirtAddr, end: UserVirtAddr) -> KResult<()> {
        let mut tree = self.vmas.write();
        let (mut cursor, mut regions, mut origin) = (start, 0usize, None);
        for (_, v) in tree.map.range(start..) {
            if v.start != cursor || cursor >= end { break; }
            if !v.flags.contains(VmaFlags::NT_FREE_PLACEHOLDER) || v.end > end { return Err(Error::Inval); }
            if v.mapping_origin != origin { regions += 1; origin = v.mapping_origin; }
            cursor = v.end;
        }
        // The last region must end at `end`, not continue past it.
        let continues = tree.find_containing(end).is_some_and(|v| v.start == end && v.mapping_origin == origin && origin.is_some());
        if cursor != end || regions < 2 || continues { return Err(Error::Inval); }
        if tree.find_containing(start).map(|v| v.mapping_origin) != Some(Some(start)) { return Err(Error::Inval); }
        tree.edit_range(start, end, |v| v.mapping_origin = Some(start));
        Ok(())
    }
}
