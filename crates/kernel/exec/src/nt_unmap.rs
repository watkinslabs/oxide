//! One owner for releasing an NT-managed user range: VMA removal, page-table
//! zap, frame release and TLB flush together, the same work the Linux
//! `munmap` syscall does. NT frees (`NtFreeVirtualMemory`, heap extents,
//! section views, TEBs) all land here; a VMA-only removal leaves the old
//! frames mapped, so a re-allocation at the same address reads the previous
//! occupant's bytes instead of zeros and every freed frame leaks.

use hal::UserVirtAddr;
use vmm::AddressSpace;

#[cfg(target_os = "oxide-kernel")]
mod owner {
    use super::*;
    /// # C: O(pages) page-table walk + O(K log N_vmas)
    /// # Ctx: process; # Sleeps: no
    pub fn unmap_range(as_: &AddressSpace, base: UserVirtAddr, size: usize) -> Result<(), ()> {
        pmm::user_as::munmap_in(as_, base, size)
    }

    /// Drop the frames under a range whose VMAs stay: the page-table half of
    /// a decommit, the work `MADV_DONTNEED` does.
    /// # C: O(pages) page-table walk; # Ctx: process; # Sleeps: no
    pub fn discard_range(as_: &AddressSpace, base: UserVirtAddr, size: usize) -> Result<(), ()> {
        match pmm::user_as::evict_foreign_pages_in_range(as_, base.as_u64(), size as u64) { 0 => Ok(()), _ => Err(()) }
    }
}

#[cfg(not(target_os = "oxide-kernel"))]
mod owner {
    use super::*;
    /// Hosted address spaces carry no page tables; VMA removal is the whole
    /// operation. # C: O(K log N_vmas)
    pub fn unmap_range(as_: &AddressSpace, base: UserVirtAddr, size: usize) -> Result<(), ()> {
        as_.munmap(base, size).map_err(|_| ())
    }

    /// Hosted address spaces hold no frames to discard. # C: O(1)
    pub fn discard_range(_as: &AddressSpace, _base: UserVirtAddr, _size: usize) -> Result<(), ()> { Ok(()) }
}

pub use owner::{discard_range, unmap_range};
