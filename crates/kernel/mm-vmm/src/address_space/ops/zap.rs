use super::*;
use crate::uffd::{UffdEvent, UffdEventKind};

impl AddressSpace {
    /// Validate the entire operation before clearing its first leaf. Keep the
    /// mmap write lock from admission through TLB completion and VMA removal,
    /// so a fault cannot repopulate a leaf between zap and detach.
    pub fn zap_range(&self, addr: UserVirtAddr, len: usize, detach: bool,
                     mut zap: impl FnMut(&Vma, core::ops::Range<u64>)) -> KResult<()> {
        validate_len(len)?;
        validate_aligned(addr)?;
        let start = addr.as_u64();
        let end = end_of_raw(addr, len as u64)?;
        if end > hal::USER_VA_END { return Err(Error::Inval); }
        let mut retired = crate::tree::RetiredVmas::new();
        let mut tree = self.vmas.write();
        let watchers = self.zap_locked(&tree, addr, end, detach, &mut zap)?;
        if detach { self.detach_vma_range(&mut tree, addr, end, &mut retired); }
        drop(tree);
        drop(retired);
        let event = if detach { UffdEvent::Unmap { start, end } } else { UffdEvent::Remove { start, end } };
        crate::address_space::uffd::uffd_change_complete(watchers, event);
        Ok(())
    }
    pub(crate) fn validate_remap_source(&self, tree: &VmaTree, start: UserVirtAddr, end: u64) -> KResult<()> {
        if end > hal::USER_VA_END { return Err(Error::Inval); }
        if tree.any_sealed_raw_end(start, end) { return Err(Error::Perm); }
        if tree.refuses_split_raw_end(start, end) || Self::huge_split_refused_in(tree, start, end) {
            return Err(Error::Inval);
        }
        Ok(())
    }

    /// Validate and visit a range in an existing mmap write transaction. The caller
    /// completes the userfault notification after releasing the mapping semaphore.
    pub(crate) fn zap_locked(&self, tree: &VmaTree, addr: UserVirtAddr, end: u64, detach: bool,
        zap: &mut dyn FnMut(&Vma, core::ops::Range<u64>)) -> KResult<Vec<Arc<dyn crate::UffdContext>>> {
        let start = addr.as_u64();
        if start > end || end > hal::USER_VA_END { return Err(Error::Inval); }
        if detach && tree.any_sealed_raw_end(addr, end) { return Err(Error::Perm); }
        if (detach && tree.refuses_split_raw_end(addr, end)) || Self::huge_split_refused_in(tree, addr, end) {
            return Err(Error::Inval);
        }
        let kind = if detach { UffdEventKind::Unmap } else { UffdEventKind::Remove };
        let watchers = self.uffd_change_begin_locked(tree, start, end, kind);
        for v in tree.intersecting(addr, end) {
            zap(v, start.max(v.start.as_u64())..end.min(v.end.as_u64()));
        }
        Ok(watchers)
    }

}
