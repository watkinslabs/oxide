use super::*;

/// One NT allocation: the abutting VMAs that share one mapping origin, or a
/// lone VMA that carries none. `private` holds when every fragment is
/// anonymous memory outside a section view, the only kind a virtual-memory
/// free or decommit may name.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtRegion {
    pub start: UserVirtAddr,
    pub end: UserVirtAddr,
    pub origin: Option<UserVirtAddr>,
    pub private: bool,
    pub write_watch: bool,
    /// Every fragment came from a placeholder; a release may return it to one.
    pub placeholder: bool,
    /// Every fragment is a free placeholder.
    pub free_placeholder: bool,
}

fn private_fragment(v: &Vma) -> bool {
    matches!(v.backing, VmaBacking::Anonymous) && !v.flags.contains(VmaFlags::NT_SECTION_VIEW)
}

impl AddressSpace {
    /// The NT allocation containing `va`, walked outward from its VMA through
    /// abutting fragments that carry the same origin. Protection and commit
    /// splits fragment an allocation; they never end it.
    /// # C: O(K + log N) for K fragments
    pub fn nt_region(&self, va: UserVirtAddr) -> Option<NtRegion> {
        let tree = self.vmas.read();
        let vma = tree.find_containing(va)?;
        let mut region = NtRegion {
            start: vma.start, end: vma.end, origin: vma.mapping_origin,
            private: private_fragment(vma), write_watch: vma.flags.contains(VmaFlags::NT_WRITE_WATCH),
            placeholder: vma.flags.contains(VmaFlags::NT_PLACEHOLDER),
            free_placeholder: vma.flags.contains(VmaFlags::NT_FREE_PLACEHOLDER),
        };
        let Some(origin) = vma.mapping_origin else { return Some(region) };
        for (_, v) in tree.map.range(..vma.start).rev() {
            if v.end != region.start || v.mapping_origin != Some(origin) { break; }
            region.start = v.start;
            region.private &= private_fragment(v);
            region.write_watch |= v.flags.contains(VmaFlags::NT_WRITE_WATCH);
            region.placeholder &= v.flags.contains(VmaFlags::NT_PLACEHOLDER);
            region.free_placeholder &= v.flags.contains(VmaFlags::NT_FREE_PLACEHOLDER);
        }
        for (_, v) in tree.map.range(vma.end..) {
            if v.start != region.end || v.mapping_origin != Some(origin) { break; }
            region.end = v.end;
            region.private &= private_fragment(v);
            region.write_watch |= v.flags.contains(VmaFlags::NT_WRITE_WATCH);
            region.placeholder &= v.flags.contains(VmaFlags::NT_PLACEHOLDER);
            region.free_placeholder &= v.flags.contains(VmaFlags::NT_FREE_PLACEHOLDER);
        }
        Some(region)
    }

    /// Re-home the fragments starting in `[start, end)` on `origin`. A release
    /// that removes the head or the middle of an allocation leaves a remainder
    /// that is an allocation of its own, based where the remainder begins.
    /// # C: O(K + log N)
    pub fn retag_mapping_origin(&self, start: UserVirtAddr, end: UserVirtAddr, origin: UserVirtAddr) {
        let mut tree = self.vmas.write();
        for (_, v) in tree.map.range_mut(start..end) { v.mapping_origin = Some(origin); }
    }
}
