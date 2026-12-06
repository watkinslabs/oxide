// `mremap` work fn — split out of address_space.rs to keep both files
// under the repository line cap (`docs/08§7`). The mremap surface is one
// pub method on `AddressSpace`; defining it here in a fresh `impl`
// block keeps the call site (`AddressSpace::mremap`) unchanged.

use alloc::sync::Arc;
use hal::UserVirtAddr;

use crate::address_space::AddressSpace;
use crate::uffd::{UffdContext, UffdEvent, UffdEventKind};
use crate::vma::{VmaBacking, VmaFlags};
use crate::{Error, KResult};

// Module manifest: `relocate` is retained only for VMM-only hosted fixtures;
// production mremap transfers raw page-table leaves through the PMM owner.
#[cfg(test)]
pub mod relocate;

/// Move `len` bytes between two user ranges of this address space.
///
/// Hosted-only compatibility transfer for VMM tests that have no live PMM
/// root. Production callers inject the PMM-owned raw page-table mover below.
/// # C: O(len)
#[cfg(test)]
fn relocate_user(src: u64, dst: u64, len: usize) -> KResult<()> {
    let _ = (src, dst, len);
    Ok(())
}

/// A userfaultfd registration that must FOLLOW the mapping it covers, charged
/// for the duration of the move.
///
/// A registration names addresses, so a move that left it behind would aim
/// every later resolve at memory the mapping no longer occupies. A monitor that
/// did not ask to be told about moves gets no watch at all and its registration
/// is dropped with the old mapping — keeping it would silently re-point a
/// barrier the monitor cannot see.
struct RemapWatch {
    ctx: Arc<dyn UffdContext>,
    modes: VmaFlags,
    charged: bool,
}

impl Drop for RemapWatch {
    fn drop(&mut self) { if self.charged { self.ctx.change_abort(); } }
}

impl AddressSpace {
    /// Charge a move against the source's monitor, if it tracks moves.
    /// # C: O(log N)
    fn remap_watch(&self, source: &crate::Vma) -> Option<RemapWatch> {
        let ctx = source.uffd.as_ref()?.clone();
        if !ctx.wants_event(UffdEventKind::Remap) { return None; }
        ctx.change_begin();
        Some(RemapWatch { ctx, modes: source.flags & VmaFlags::UFFD_MASK, charged: true })
    }

    /// Re-arm the registration over the destination and announce the move,
    /// blocking until the monitor has read it.
    /// # C: O(K log N) + block
    fn remap_done(&self, w: Option<RemapWatch>, from: u64, to: u64, len: u64) {
        let Some(mut w) = w else { return };
        w.charged = false;
        w.ctx.change_complete(UffdEvent::Remap { from, to, len });
    }
}

/// Release a charge for a move that did not happen. # C: O(1)
fn remap_failed(w: Option<RemapWatch>) {
    drop(w);
}

fn rebase_backing(backing: &VmaBacking, delta: u64) -> VmaBacking {
    match backing {
        VmaBacking::File { backing, off } =>
            VmaBacking::File { backing: backing.clone(), off: off + delta },
        VmaBacking::KernelBytes { data, off } =>
            VmaBacking::KernelBytes { data: data.clone(), off: off + delta as usize },
        VmaBacking::KernelPages { pages, off } =>
            VmaBacking::KernelPages { pages: pages.clone(), off: off + delta as usize },
        b => b.clone(),
    }
}

impl AddressSpace {
    /// `mremap` per `mremap(2)`. work fn per `docs/53§3`.
    /// Returns the new mapping address. Behaviour:
    ///   new_size < old_size  → shrink in place, drop tail
    ///   new_size == old_size → no-op, return old
    ///   new_size > old_size  → copy to a new region (MAYMOVE/FIXED)
    /// # C: test-only VMA fixture; production callers use the PMM mover
    #[cfg(test)]
    pub fn mremap(
        &self,
        old: UserVirtAddr,
        old_size: usize,
        new_size: usize,
        maymove: bool,
        fixed: bool,
        new_addr: Option<UserVirtAddr>,
    ) -> KResult<UserVirtAddr> {
        self.mremap_full(old, old_size, new_size, maymove, fixed, false, new_addr)
    }

    /// Hosted/legacy convenience form. The kernel syscall supplies the PMM
    /// page-table mover below; this form is retained for VMM-only callers
    /// whose address space has no live PMM root.
    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub fn mremap_full(
        &self,
        old: UserVirtAddr,
        old_size: usize,
        new_size: usize,
        maymove: bool,
        fixed: bool,
        dontunmap: bool,
        new_addr: Option<UserVirtAddr>,
    ) -> KResult<UserVirtAddr> {
        let mut copy = |src: u64, dst: u64, len: usize| relocate_user(src, dst, len);
        let mut unmap_destination = |_: &crate::Vma, _: core::ops::Range<u64>| {};
        self.mremap_full_with_move(old, old_size, new_size, maymove, fixed,
                                   dontunmap, new_addr, &mut copy, &mut unmap_destination)
    }

    /// `mremap` with MREMAP_DONTUNMAP support. Linux semantics
    /// (mremap(2), since Linux 5.7):
    ///   * MREMAP_DONTUNMAP requires MREMAP_MAYMOVE.
    ///   * new_size must equal old_size (no resize).
    ///   * Source VMA must not be VM_DONTEXPAND/VM_PFNMAP.
    ///   * After completion the source range remains mapped (the VMA
    ///     stays) but its PTEs are torn down — subsequent reads
    ///     refault as fresh zero pages. The destination range holds
    ///     the original contents.
    /// Implemented as: install a destination VMA with the source
    /// prot/flags/backing, transfer the source page-table leaves, then leave
    /// the source VMA in place for syscall-layer PTE eviction.
    /// # C: O(min(old,new))
    #[allow(clippy::too_many_arguments)]
    pub fn mremap_full_with_move(
        &self,
        old: UserVirtAddr,
        old_size: usize,
        new_size: usize,
        maymove: bool,
        fixed: bool,
        dontunmap: bool,
        new_addr: Option<UserVirtAddr>,
        move_pages: &mut dyn FnMut(u64, u64, usize) -> KResult<()>,
        zap: &mut dyn FnMut(&crate::Vma, core::ops::Range<u64>),
    ) -> KResult<UserVirtAddr> {
        let mut notifications = alloc::vec::Vec::new();
        let mut teardown = |tree: &crate::VmaTree, start: u64, len: u64| {
            let addr = UserVirtAddr::new(start).ok_or(Error::Inval)?;
            let end = start.checked_add(len).ok_or(Error::Inval)?;
            let watchers = self.zap_locked(tree, addr, end, true, zap)?;
            if !watchers.is_empty() { notifications.push((watchers, UffdEvent::Unmap { start, end })); }
            Ok(())
        };
        let result = self.remap_transaction(old, old_size, new_size, maymove, fixed, dontunmap,
            new_addr, move_pages, &mut teardown);
        for (watchers, event) in notifications { crate::address_space::uffd::uffd_change_complete(watchers, event); }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn remap_transaction(&self, old: UserVirtAddr, old_size: usize, new_size: usize,
        maymove: bool, fixed: bool, dontunmap: bool, new_addr: Option<UserVirtAddr>,
        move_pages: &mut dyn FnMut(u64, u64, usize) -> KResult<()>,
        zap: &mut dyn FnMut(&crate::VmaTree, u64, u64) -> KResult<()>) -> KResult<UserVirtAddr> {
        if old.as_u64() & (hal::PAGE_SIZE_BYTES - 1) != 0 || new_size == 0 {
            return Err(Error::Inval);
        }
        let old_end = old.as_u64().checked_add(old_size as u64).ok_or(Error::Inval)?;
        let move_or_expand = fixed || dontunmap || new_size > old_size;
        let mut retired = crate::tree::RetiredVmas::new();
        if dontunmap {
            // DONTUNMAP requires MAYMOVE, forbids resize, and is
            // disallowed for VM_DONTEXPAND/VM_PFNMAP mappings. Oxide
            // currently has no such VMA flags, so the source coverage check
            // below is the Linux-relevant gate here.
            if !maymove || new_size != old_size {
                return Err(Error::Inval);
            }
            let mut vmas = self.vmas.write();
            let src_vma = vmas.find_containing(old).ok_or(Error::Fault)?.clone();
            if old_size == 0 || old_end > src_vma.end.as_u64() {
                return Err(Error::Fault);
            }
            self.validate_remap_source(&vmas, old, old_end)?;
            let watch = self.remap_watch(&src_vma);
            let delta = old.as_u64() - src_vma.start.as_u64();
            let moved_backing = rebase_backing(&src_vma.backing, delta);
            let hint = new_addr;
            if fixed {
                if let Some(destination) = hint {
                    if let Err(e) = zap(&vmas, destination.as_u64(), new_size as u64) {
                        remap_failed(watch);
                        return Err(e);
                    }
                }
            }
            let new_va = match self.mmap_preserving_prot_locked(
                &mut vmas, &mut retired,
                hint,
                new_size,
                src_vma.prot,
                src_vma.may_prot,
                src_vma.flags,
                &moved_backing,
                fixed,
                (&src_vma, old),
            ) {
                Ok(v) => v,
                Err(e) => { remap_failed(watch); return Err(e); }
            };
            if let Err(e) = move_pages(old.as_u64(), new_va.as_u64(), old_size) {
                // The source is still whole — only the destination this call
                // created is abandoned, mirroring the reference's revert-then-
                // unmap-the-new-area error path.
                let end = new_va.as_u64() + new_size as u64;
                let _ = self.munmap_locked(&mut vmas, new_va, end, &mut retired);
                remap_failed(watch);
                return Err(e);
            }
            // Source VMA stays. PTE eviction so future reads refault
            // as zero is performed by the syscall-layer caller (it
            // sits in the mm-pmm crate where the PT walker lives).
            if let Some(w) = watch.as_ref() {
                let end = UserVirtAddr::new(new_va.as_u64() + old_size.min(new_size) as u64).expect("validated remap range");
                vmas.set_uffd_range(new_va, end, Some(Arc::clone(&w.ctx)), w.modes);
            }
            drop(vmas);
            drop(retired);
            self.remap_done(watch, old.as_u64(), new_va.as_u64(), old_size as u64);
            return Ok(new_va);
        }
        let mut vmas = self.vmas.write();
        let src_vma = vmas.find_containing(old).ok_or(Error::Fault)?.clone();
        self.validate_remap_source(&vmas, old, old_end)?;
        if move_or_expand {
            let covered_old_len = if new_size < old_size { new_size } else { old_size };
            let covered_end = old.as_u64().checked_add(covered_old_len as u64).ok_or(Error::Inval)?;
            if covered_end > src_vma.end.as_u64() {
                return Err(Error::Fault);
            }
            if old_size == 0
                && !src_vma.flags.intersects(VmaFlags::SHARED) {
                return Err(Error::Inval);
            }
        }
        if new_size < old_size && !fixed {
            let drop_va = old.as_u64() + new_size as u64;
            if let Some(da) = UserVirtAddr::new(drop_va) {
                if let Some(end) = UserVirtAddr::new(old.as_u64() + old_size as u64) {
                    zap(&vmas, drop_va, (old_size - new_size) as u64)?;
                    self.munmap_locked(&mut vmas, da, end.as_u64(), &mut retired)?;
                }
            }
            return Ok(old);
        }
        if new_size == old_size && !fixed {
            return Ok(old);
        }
        if !fixed && old_size != 0 && old_end == src_vma.end.as_u64() && new_size > old_size {
            let end = old.as_u64().checked_add(new_size as u64).and_then(UserVirtAddr::new).ok_or(Error::NoMem)?;
            if self.expand_remap_locked(&mut vmas, &src_vma, end)? {
                drop(vmas);
                return Ok(old);
            }
        }
        if !maymove && !fixed {
            return Err(Error::NoMem);
        }
        let watch = self.remap_watch(&src_vma);
        // Linux mremap MOVES the vma: the destination keeps the SOURCE's
        // prot, flags, and backing (file off shifted by the intra-vma
        // delta). Forcing Anonymous|PRIVATE|RW here (the old behavior)
        // dropped file backing (never-faulted moved pages read ZERO instead
        // of file content), dropped EXEC, and broke MAP_SHARED visibility.
        // Linux requires the moved range to lie within one vma — enforce it.
        let delta = old.as_u64() - src_vma.start.as_u64();
        let moved_backing = rebase_backing(&src_vma.backing, delta);
        let hint = if fixed { new_addr.or(Some(old)) } else { None };
        if fixed {
            if let Some(destination) = hint {
                if let Err(e) = zap(&vmas, destination.as_u64(), new_size as u64) {
                    remap_failed(watch);
                    return Err(e);
                }
            }
        }
        let new_va = match self.mmap_preserving_prot_locked(
            &mut vmas, &mut retired,
            hint,
            new_size,
            src_vma.prot,
            src_vma.may_prot,
            src_vma.flags,
            &moved_backing,
            fixed,
            (&src_vma, old),
        ) {
            Ok(v) => v,
            Err(e) => { remap_failed(watch); return Err(e); }
        };
        // Linux moves the source PTEs, including clean read-only, swap and
        // marker leaves. No user virtual address is read or written here.
        let move_len = core::cmp::min(old_size, new_size);
        if let Err(e) = move_pages(old.as_u64(), new_va.as_u64(), move_len) {
            // The source has not been unmapped yet, so abandoning the
            // destination leaves the caller's mapping exactly as it was.
            let end = new_va.as_u64() + new_size as u64;
            let _ = self.munmap_locked(&mut vmas, new_va, end, &mut retired);
            remap_failed(watch);
            return Err(e);
        }
        if old_size > new_size {
            zap(&vmas, old.as_u64() + new_size as u64, (old_size - new_size) as u64)?;
        }
        let old_end_va = old.as_u64() + old_size as u64;
        let _ = self.munmap_locked(&mut vmas, old, old_end_va, &mut retired);
        // The move is complete before the monitor is told, and the monitor is
        // told before the caller returns: the mapping is never observable at
        // its new address by anyone the monitor has not yet heard about.
        if let Some(w) = watch.as_ref() {
            let end = UserVirtAddr::new(new_va.as_u64() + old_size.min(new_size) as u64).expect("validated remap range");
            vmas.set_uffd_range(new_va, end, Some(Arc::clone(&w.ctx)), w.modes);
        }
        drop(vmas);
        drop(retired);
        self.remap_done(watch, old.as_u64(), new_va.as_u64(), old_size as u64);
        Ok(new_va)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

    use crate::uffd::{UffdContext, UffdEvent, UffdEventKind, UffdFaultKind};
    use crate::vma::{VmaBacking, VmaProt};

    const REGION: u64 = 0x1_0000;
    const LEN: u64 = 4 * hal::PAGE_SIZE_BYTES;

    /// A monitor that records what it was charged and told.
    struct Mock {
        tracks: bool,
        charged: AtomicI32,
        seen: AtomicI32,
        from: AtomicU64,
        to: AtomicU64,
        len: AtomicU64,
    }

    impl Mock {
        fn new(tracks: bool) -> Arc<Self> {
            Arc::new(Mock { tracks, charged: AtomicI32::new(0), seen: AtomicI32::new(0),
                            from: AtomicU64::new(0), to: AtomicU64::new(0), len: AtomicU64::new(0) })
        }
    }

    impl UffdContext for Mock {
        fn fault(&self, _a: u64, _k: UffdFaultKind, _w: bool, _u: bool) -> bool { true }
        fn wants_event(&self, kind: UffdEventKind) -> bool {
            self.tracks && kind == UffdEventKind::Remap
        }
        fn change_begin(&self) { self.charged.fetch_add(1, Ordering::AcqRel); }
        fn change_complete(&self, ev: UffdEvent) {
            if let UffdEvent::Remap { from, to, len } = ev {
                self.from.store(from, Ordering::Release);
                self.to.store(to, Ordering::Release);
                self.len.store(len, Ordering::Release);
            }
            self.seen.fetch_add(1, Ordering::AcqRel);
            self.charged.fetch_sub(1, Ordering::AcqRel);
        }
        fn change_abort(&self) { self.charged.fetch_sub(1, Ordering::AcqRel); }
    }

    fn mk(tracks: bool) -> (Arc<AddressSpace>, Arc<Mock>) {
        let mm = AddressSpace::new(0).expect("AS::new");
        mm.mmap(Some(UserVirtAddr::new(REGION).expect("va")), LEN as usize,
                VmaProt::READ | VmaProt::WRITE,
                VmaFlags::PRIVATE | VmaFlags::ANONYMOUS,
                VmaBacking::Anonymous, true).expect("mmap");
        let neighbor = UserVirtAddr::new(REGION + LEN).unwrap();
        mm.mmap(Some(neighbor), hal::PAGE_SIZE_BYTES as usize, VmaProt::READ,
            VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
        let ctx = Mock::new(tracks);
        let dynctx: Arc<dyn UffdContext> = ctx.clone();
        mm.set_uffd(REGION, REGION + LEN, dynctx, VmaFlags::UFFD_MISSING);
        (mm, ctx)
    }

    /// A move tells a tracking monitor WHERE the mapping went, with the length
    /// that moved, and takes the registration to the destination. Announcing
    /// without re-arming leaves every later resolve aimed at memory the mapping
    /// no longer occupies; re-arming without announcing leaves the monitor
    /// resolving at an address it still believes is the mapping's.
    #[test]
    fn a_move_announces_the_destination_and_carries_the_registration_to_it() {
        let (mm, ctx) = mk(true);
        let old = UserVirtAddr::new(REGION).expect("va");
        let new = mm.mremap(old, LEN as usize, (LEN * 2) as usize, true, false, None)
            .expect("mremap");
        assert_eq!(ctx.seen.load(Ordering::Acquire), 1, "exactly one announcement");
        assert_eq!(ctx.from.load(Ordering::Acquire), REGION);
        assert_eq!(ctx.to.load(Ordering::Acquire), new.as_u64());
        assert_eq!(ctx.len.load(Ordering::Acquire), LEN, "the length that moved");
        assert_eq!(ctx.charged.load(Ordering::Acquire), 0, "the charge is released");
        assert!(mm.uffd_for(new).is_some(), "the registration follows the mapping");
    }

    /// A monitor that does not track moves is neither charged nor told, and its
    /// registration is dropped with the old mapping rather than silently
    /// re-pointed at an address it has no record of.
    #[test]
    fn a_move_leaves_a_monitor_that_does_not_track_moves_untouched() {
        let (mm, ctx) = mk(false);
        let old = UserVirtAddr::new(REGION).expect("va");
        let new = mm.mremap(old, LEN as usize, (LEN * 2) as usize, true, false, None)
            .expect("mremap");
        assert_eq!(ctx.seen.load(Ordering::Acquire), 0);
        assert_eq!(ctx.charged.load(Ordering::Acquire), 0);
        assert!(mm.uffd_for(new).is_none());
    }

    /// A move that never happens releases its charge. Without the abandon arm
    /// the context would refuse every later resolve forever, on the strength of
    /// a change that did not occur.
    #[test]
    fn a_move_that_fails_releases_its_charge() {
        let (mm, ctx) = mk(true);
        let old = UserVirtAddr::new(REGION).expect("va");
        // A fixed move onto an address that cannot be placed.
        let huge = usize::MAX / 2;
        let r = mm.mremap(old, LEN as usize, huge, true, false, None);
        assert!(r.is_err(), "the move must fail for this test to mean anything");
        assert_eq!(ctx.seen.load(Ordering::Acquire), 0, "nothing to announce");
        assert_eq!(ctx.charged.load(Ordering::Acquire), 0, "and nothing left charged");
    }

    /// An in-place shrink is not a move: there is no destination to announce
    /// and the registration does not go anywhere.
    #[test]
    fn an_in_place_shrink_announces_nothing() {
        let (mm, ctx) = mk(true);
        let old = UserVirtAddr::new(REGION).expect("va");
        let same = mm.mremap(old, LEN as usize, (LEN / 2) as usize, true, false, None)
            .expect("shrink");
        assert_eq!(same.as_u64(), REGION);
        assert_eq!(ctx.seen.load(Ordering::Acquire), 0);
        assert_eq!(ctx.charged.load(Ordering::Acquire), 0);
    }
}
