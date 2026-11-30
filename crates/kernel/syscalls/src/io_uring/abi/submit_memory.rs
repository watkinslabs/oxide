use alloc::sync::Arc;
use vmm::AddressSpace;

/// Address space used for deferred request access and polled read completion.
pub struct SubmitMemory(Arc<AddressSpace>);

impl SubmitMemory {
    /// Capture the live submitting task's address space. # C: O(1)
    pub fn capture(mm: Arc<AddressSpace>) -> Option<Self> {
        mm.mmget_not_zero().then(|| Self(mm))
    }

    /// The page tables used to issue this submission. # C: O(1)
    pub fn mm(&self) -> &Arc<AddressSpace> { &self.0 }
}

impl Drop for SubmitMemory {
    fn drop(&mut self) { AddressSpace::mmput(self.0.clone()); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_submission_keeps_user_mappings_live_through_last_access() {
        let mm = AddressSpace::new(0).unwrap();
        mm.mmget();
        mm.mmap(Some(hal::UserVirtAddr::new(0x10000).unwrap()), 4096, vmm::VmaProt::READ,
            vmm::VmaFlags::PRIVATE | vmm::VmaFlags::ANONYMOUS,
            vmm::VmaBacking::Anonymous, false).unwrap();
        let request = SubmitMemory::capture(mm.clone()).unwrap();
        AddressSpace::mmput(mm.clone());
        assert_eq!(request.mm().vma_count(), 1);
        drop(request);
        assert_eq!(mm.vma_count(), 0);
    }

    #[test]
    fn a_structural_observer_cannot_reopen_a_retired_address_space() {
        let mm = AddressSpace::new(0).unwrap();
        mm.mmget();
        AddressSpace::mmput(mm.clone());
        assert!(SubmitMemory::capture(mm).is_none());
    }

}
