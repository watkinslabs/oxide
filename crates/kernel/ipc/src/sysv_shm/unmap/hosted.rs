//! Hosted build: no page tables exist, so removing the VMA is the whole unmap.

/// # C: O(K + log N)
pub(in crate::sysv_shm) fn unmap(mm: &vmm::AddressSpace, at: hal::UserVirtAddr, len: usize) {
    let _ = mm.munmap(at, len);
}
