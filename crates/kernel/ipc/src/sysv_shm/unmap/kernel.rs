//! Kernel build: an attachment fragment leaves the address space through the
//! same full unmap as munmap(2) — VMA removal, page-table zap, TLB flush.

/// # C: O(pages in range); # Sleeps: yes; # Ctx: syscall, no spinlock held
pub(in crate::sysv_shm) fn unmap(mm: &vmm::AddressSpace, at: hal::UserVirtAddr, len: usize) {
    let _ = pmm::user_as::munmap_in(mm, at, len);
}
