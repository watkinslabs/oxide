// VMA iteration: the one way a caller visits more than one VMA.
//
// Linux walks the maple tree under mmap_lock (`for_each_vma`,
// `for_each_vma_range`) and never copies the whole tree; a range walk costs
// the VMAs in the range, not the address space. A caller that must release
// the lock before acting on what it found copies only the VMAs it needs, and
// that copy is fallible (`kvmalloc_array` shape): a mm with tens of thousands
// of VMAs must not turn one madvise into a multi-megabyte contiguous kernel
// allocation that aborts the kernel when memory is short.

use alloc::vec::Vec;
use hal::{UserVirtAddr, USER_VA_END};

use super::AddressSpace;
use crate::{Error, KResult, Vma};

/// Clamp `[start, end)` to user space; `None` when nothing of it is user space.
/// # C: O(1)
pub(crate) fn user_span(start: u64, end: u64) -> Option<(UserVirtAddr, u64)> {
    let end = end.min(USER_VA_END);
    if start >= end { return None; }
    Some((UserVirtAddr::new(start)?, end))
}

/// Append `vma` to `out`, failing instead of aborting when the heap is short.
/// # C: O(1) amortised
fn push_fallible(out: &mut Vec<Vma>, vma: &Vma) -> KResult<()> {
    out.try_reserve(1).map_err(|_| Error::NoMem)?;
    out.push(vma.clone());
    Ok(())
}

impl AddressSpace {
    /// Visit, in ascending order under the mmap read lock, every VMA that
    /// intersects `[start, end)`; `visit` returns `false` to stop. Linux
    /// `for_each_vma_range`. `visit` runs with the lock held: it must not take
    /// this mm's locks, fault on user memory, or sleep.
    /// # Lk: mmap read. # Sleeps: no (the visitor must not). # C: O(log N + K)
    pub fn walk_vmas_in(&self, start: u64, end: u64, mut visit: impl FnMut(&Vma) -> bool) {
        let Some((start, end)) = user_span(start, end) else { return; };
        let tree = self.vmas.read();
        for vma in tree.intersecting(start, end) { if !visit(vma) { break; } }
    }

    /// Visit every VMA of this mm; `walk_vmas_in` over all of user space.
    /// Linux `for_each_vma`. # Lk: mmap read. # C: O(N)
    pub fn walk_vmas(&self, mut visit: impl FnMut(&Vma) -> bool) {
        let tree = self.vmas.read();
        for vma in tree.iter() { if !visit(vma) { break; } }
    }

    /// The first VMA ending above `at`, copied: Linux `find_vma`. A cursor
    /// walk that changes the tree between steps advances with this instead of
    /// copying the tree. # Lk: mmap read. # C: O(log N)
    pub fn find_vma_from(&self, at: u64) -> Option<Vma> {
        let mut found = None;
        self.walk_vmas_in(at, USER_VA_END, |vma| { found = Some(vma.clone()); false });
        found
    }

    /// Copy the VMAs intersecting `[start, end)` for a caller that acts on
    /// them after dropping the lock. `Err(NoMem)` when the copy cannot be
    /// allocated. # Lk: mmap read. # C: O(log N + K)
    pub fn snapshot_vmas_in(&self, start: u64, end: u64) -> KResult<Vec<Vma>> {
        let Some((start, end)) = user_span(start, end) else { return Ok(Vec::new()); };
        let tree = self.vmas.read();
        let mut out = Vec::new();
        for vma in tree.intersecting(start, end) { push_fallible(&mut out, vma)?; }
        Ok(out)
    }

    /// Snapshot every VMA for existing whole-mm readers. Range syscalls must
    /// use the fallible `snapshot_vmas_in` path above instead of risking this
    /// potentially large infallible allocation. # Lk: mmap read. # C: O(N)
    pub fn snapshot_vmas(&self) -> Vec<Vma> {
        self.vmas.read().iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{VmaBacking, VmaFlags, VmaProt};

    const PAGE: usize = hal::PAGE_SIZE_BYTES as usize;

    fn uva(value: u64) -> UserVirtAddr { UserVirtAddr::new(value).unwrap() }

    fn mapped() -> alloc::sync::Arc<AddressSpace> {
        let mm = AddressSpace::new(0).unwrap();
        for address in [0x4000_0000, 0x4000_2000, 0x4000_4000] {
            mm.mmap(Some(uva(address)), PAGE, VmaProt::READ,
                VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
        }
        mm
    }

    #[test]
    fn range_snapshot_copies_only_intersections() {
        let mm = mapped();
        let vmas = mm.snapshot_vmas_in(0x4000_1000, 0x4000_3000).unwrap();
        assert_eq!(vmas.iter().map(|vma| vma.start.as_u64()).collect::<Vec<_>>(),
            [0x4000_2000]);
    }

    #[test]
    fn locked_walk_is_ordered_and_can_stop() {
        let mm = mapped();
        let mut seen = Vec::new();
        mm.walk_vmas_in(0x4000_0000, 0x4000_5000, |vma| {
            seen.push(vma.start.as_u64());
            seen.len() < 2
        });
        assert_eq!(seen, [0x4000_0000, 0x4000_2000]);
    }

    #[test]
    fn find_vma_from_crosses_a_hole() {
        let mm = mapped();
        assert_eq!(mm.find_vma_from(0x4000_1000).unwrap().start.as_u64(), 0x4000_2000);
    }
}
