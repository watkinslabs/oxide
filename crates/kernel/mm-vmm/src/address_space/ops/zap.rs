use super::*;
use core::sync::atomic::{AtomicPtr, Ordering};
use crate::uffd::{UffdEvent, UffdEventKind};

/// Machine leaf teardown PMM installs at user-address-space init: clear every
/// leaf of one VMA's span, put its pages and complete the TLB invalidation.
pub type UnmapLeavesHook = fn(&AddressSpace, &Vma, core::ops::Range<u64>);

static UNMAP_LEAVES: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install the leaf teardown a replacing placement runs. # C: O(1)
pub fn install_unmap_leaves_hook(hook: UnmapLeavesHook) {
    UNMAP_LEAVES.store(hook as *mut (), Ordering::Release);
}

fn unmap_leaves_hook() -> Option<UnmapLeavesHook> {
    let raw = UNMAP_LEAVES.load(Ordering::Acquire);
    if raw.is_null() { return None; }
    // SAFETY: only `install_unmap_leaves_hook` stores into UNMAP_LEAVES, and
    // it stores a function pointer of exactly this type for kernel lifetime.
    Some(unsafe { core::mem::transmute::<*mut (), UnmapLeavesHook>(raw) })
}

/// Userfault unmap announcements charged inside one mmap write transaction,
/// completed once the writer is released.
pub(crate) type UnmapNotices = Vec<(Vec<Arc<dyn crate::UffdContext>>, UffdEvent)>;

/// Announce every charged unmap; called with no VMA lock held. # C: O(N_watchers) + block
pub(crate) fn complete_unmap_notices(notices: UnmapNotices) {
    for (watchers, event) in notices { crate::address_space::uffd::uffd_change_complete(watchers, event); }
}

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
    /// MAP_FIXED replacement of `[start, end)` inside the caller's mmap write
    /// transaction: validate, clear every leaf while the old VMAs are still in
    /// the tree, then detach them. No other mapping can be placed in the range
    /// between teardown and the caller's insert. # C: O(K + log N + leaves)
    pub(crate) fn replace_locked(&self, tree: &mut VmaTree, start: UserVirtAddr, end: u64,
        retired: &mut crate::tree::RetiredVmas, notices: &mut UnmapNotices) -> KResult<()> {
        let hook = unmap_leaves_hook();
        let watchers = self.zap_locked(tree, start, end, true, &mut |vma, span| {
            if let Some(hook) = hook { hook(self, vma, span); }
        })?;
        if !watchers.is_empty() { notices.push((watchers, UffdEvent::Unmap { start: start.as_u64(), end })); }
        self.detach_vma_range(tree, start, end, retired);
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
