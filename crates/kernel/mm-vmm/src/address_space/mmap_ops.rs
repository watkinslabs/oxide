// Address-space-owned mmap placement and insertion.

use hal::UserVirtAddr;

use crate::hole::hole_clear;
use crate::vma::{FileBackingError, FileMmapSetup, NtProtect, Vma, VmaBacking, VmaFileRef, VmaFlags, VmaProt};
use crate::{Error, KResult, MdweAdmission, MmapError, MmapPlacement};
use crate::tree::VmaTree;

use super::layout::{end_of, is_aligned, validate_aligned, validate_len};
use super::limits::MMAP_TOP;
use super::AddressSpace;

/// The NT allocation a new VMA belongs to: none, its own (it is the origin),
/// or one placed earlier at the given base.
#[derive(Clone, Copy)]
pub(super) enum Origin { None, Own(NtProtect), At(UserVirtAddr) }

pub(super) enum MdweMode {
    Check,
    Admitted(MdweAdmission),
    Preserve,
}

impl AddressSpace {
    /// Place a new VMA per `11§3` `mmap`.
    ///
    /// - `hint`: candidate placement; with `fixed = true` the request
    ///   is honored exactly (any overlap is cleared first per `11§6`
    ///   `MAP_FIXED`); with `fixed = false` the hint is advisory and a
    ///   first-fit hole search runs if the hint doesn't fit.
    /// - `len`: must be a non-zero multiple of `PAGE_SIZE_BYTES`.
    /// - returns the VMA's start VA on success.
    ///
    /// Returns `Err(Inval)` for misaligned / zero-length requests or
    /// if the hint is `None` while `fixed = true`. `Err(NoMem)` if no
    /// hole large enough exists in the user range.
    /// # C: O(log N) hint path; O(N) hole search fallback
    pub fn mmap(
        &self,
        hint: Option<UserVirtAddr>,
        len: usize,
        prot: VmaProt,
        flags: VmaFlags,
        backing: VmaBacking,
        fixed: bool,
    ) -> KResult<UserVirtAddr> {
        self.mmap_with_may(hint, len, prot, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC,
            flags, backing, fixed)
    }

    /// Linux `get_unmapped_area(NULL, 0, len, 0, 0)`: the address the top-down
    /// arena search would hand out for `len` bytes, WITHOUT mapping anything.
    ///
    /// The ELF loader needs this for the two images Linux places by hint-0
    /// mmap rather than by an explicit bias — the PT_INTERP dynamic linker
    /// and a PIE with no interpreter — so both inherit `mmap_base`'s
    /// randomisation.
    /// Reserving-then-unmapping to learn the same address would open a window
    /// where another mapping lands in the hole.
    /// # C: O(N) over VMAs
    pub fn get_unmapped_area(&self, len: usize) -> KResult<UserVirtAddr> {
        validate_len(len)?;
        let tree = self.vmas.read();
        self.unmapped_area(&tree, len as u64).ok_or(Error::NoMem)
    }

    /// One entry point that
    /// dispatches on `MMF_TOPDOWN` to `arch_get_unmapped_area_topdown` or, for
    /// the legacy layout, to `arch_get_unmapped_area`. Every hole search goes
    /// through here so the two directions cannot disagree about which anchor
    /// this mm is using.
    /// # C: O(N) over VMAs
    fn unmapped_area(&self, tree: &crate::tree::VmaTree, len: u64) -> Option<UserVirtAddr> {
        self.unmapped_area_aligned(tree, len, 1)
    }

    /// As [`AddressSpace::unmapped_area`], but the result must start on
    /// `align` — the granule a huge-page mapping's leaves demand.
    /// # C: O(N) over VMAs
    fn unmapped_area_aligned(&self, tree: &crate::tree::VmaTree, len: u64, align: u64)
        -> Option<UserVirtAddr> {
        let anchor = self.mmap_base.load(core::sync::atomic::Ordering::Acquire);
        if self.mmap_topdown() {
            crate::hole::find_hole_aligned(tree, len, if anchor == 0 { MMAP_TOP } else { anchor }, align)
        } else {
            crate::hole::find_hole_bottom_up_aligned(tree, len, anchor, align)
        }
    }

    /// Place a new VMA with Linux `VM_MAY*` permissions.
    /// # C: O(log N) hint path; O(N) hole search fallback
    pub fn mmap_with_may(
        &self,
        hint: Option<UserVirtAddr>,
        len: usize,
        prot: VmaProt,
        may_prot: VmaProt,
        flags: VmaFlags,
        backing: VmaBacking,
        fixed: bool,
    ) -> KResult<UserVirtAddr> {
        let placement = match (fixed, hint) {
            (true, Some(address)) => MmapPlacement::Fixed(address),
            (true, None) => return Err(Error::Inval),
            (false, hint) => MmapPlacement::Advisory(hint),
        };
        self.mmap_with_may_at(placement, len, prot, may_prot, flags, backing)
            .map_err(|error| match error {
                MmapError::Vmm(error) => error,
                MmapError::Exists => Error::Inval,
            })
    }

    /// Place one VMA using the canonical advisory/fixed/no-replace policy.
    /// `FixedNoReplace` tests and inserts under the same VMA write lock.
    /// # C: O(log N) exact path; O(N) advisory fallback
    pub fn mmap_with_may_at(
        &self,
        placement: MmapPlacement,
        len: usize,
        prot: VmaProt,
        may_prot: VmaProt,
        flags: VmaFlags,
        backing: VmaBacking,
    ) -> Result<UserVirtAddr, MmapError> {
        self.mmap_with_may_at_file(placement, len, prot, may_prot, flags, backing, None)
    }

    /// Place one NT allocation: a VMA whose mapping origin is its own start,
    /// set before insertion so it never merges with a neighbouring mapping.
    /// Later protection and commit splits keep the origin, which is how the
    /// allocation's extent and base stay answerable. `nt` is recorded on the
    /// VMA at birth. # C: as [`Self::mmap_with_may_at`]
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_nt_region(&self, placement: MmapPlacement, len: usize, prot: VmaProt, may_prot: VmaProt,
        flags: VmaFlags, backing: VmaBacking, nt: NtProtect) -> Result<UserVirtAddr, MmapError> {
        self.mmap_with_may_at_inner(placement, len, prot, may_prot, flags, backing, None, MdweMode::Check, Origin::Own(nt))
    }

    /// Place one VMA and retain the open description that established it.
    /// `vm_file` is independent of the selected page-backing strategy.
    /// # C: O(log N) for a free hint, O(N) for hole search, O((K + 1) log N) VMA tree work when replacing K of N mappings, plus backing callbacks.
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_with_may_at_file(
        &self,
        placement: MmapPlacement,
        len: usize,
        prot: VmaProt,
        may_prot: VmaProt,
        flags: VmaFlags,
        backing: VmaBacking,
        vm_file: Option<VmaFileRef>,
    ) -> Result<UserVirtAddr, MmapError> {
        self.mmap_with_may_at_inner(
            placement, len, prot, may_prot, flags, backing, vm_file, MdweMode::Check, Origin::None,
        )
    }

    /// Consume an owner-issued MDWE proof after MAP_FIXED page-table teardown.
    /// # C: O(log N) exact path
    pub fn mmap_with_may_at_admitted(
        &self,
        placement: MmapPlacement,
        len: usize,
        prot: VmaProt,
        may_prot: VmaProt,
        flags: VmaFlags,
        backing: VmaBacking,
        admission: MdweAdmission,
    ) -> Result<UserVirtAddr, MmapError> {
        self.mmap_with_may_at_admitted_file(
            placement, len, prot, may_prot, flags, backing, None, admission,
        )
    }

    /// MDWE-admitted counterpart of [`Self::mmap_with_may_at_file`].
    /// # C: Same placement and backing costs as `mmap_with_may_at_file`, with O(1) admission validation.
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_with_may_at_admitted_file(
        &self,
        placement: MmapPlacement,
        len: usize,
        prot: VmaProt,
        may_prot: VmaProt,
        flags: VmaFlags,
        backing: VmaBacking,
        vm_file: Option<VmaFileRef>,
        admission: MdweAdmission,
    ) -> Result<UserVirtAddr, MmapError> {
        self.mmap_with_may_at_inner(
            placement, len, prot, may_prot, flags, backing, vm_file,
            MdweMode::Admitted(admission), Origin::None,
        )
    }

    /// Locked counterpart used by `mremap`'s single mm transaction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mmap_preserving_prot_locked(
        &self,
        tree: &mut VmaTree,
        retired: &mut crate::tree::RetiredVmas,
        hint: Option<UserVirtAddr>,
        len: usize,
        prot: VmaProt,
        may_prot: VmaProt,
        flags: VmaFlags,
        backing: &VmaBacking,
        fixed: bool,
        source: (&Vma, UserVirtAddr),
        notices: &mut super::UnmapNotices,
    ) -> KResult<UserVirtAddr> {
        let placement = match (fixed, hint) {
            (true, Some(address)) => MmapPlacement::Fixed(address),
            (true, None) => return Err(Error::Inval),
            (false, hint) => MmapPlacement::Advisory(hint),
        };
        self.mmap_with_may_at_inner_locked(
            tree, retired, notices, placement, len, prot, may_prot, flags, backing, None,
            MdweMode::Preserve, Some(source), Origin::None,
        ).map_err(|error| match error {
            MmapError::Vmm(error) => error,
            MmapError::Exists => Error::Inval,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn mmap_with_may_at_inner(
        &self,
        placement: MmapPlacement,
        len: usize,
        prot: VmaProt,
        may_prot: VmaProt,
        flags: VmaFlags,
        backing: VmaBacking,
        vm_file: Option<VmaFileRef>,
        mdwe: MdweMode,
        origin: Origin,
    ) -> Result<UserVirtAddr, MmapError> {
        // Both the incoming backing (including rejection) and displaced mappings
        // outlive the write guard. Their final file release can enter filesystem I/O.
        let mut retired = crate::tree::RetiredVmas::new();
        let mut notices = super::UnmapNotices::new();
        let mut tree = self.vmas.write();
        let placed = self.mmap_with_may_at_inner_locked(&mut tree, &mut retired, &mut notices, placement,
            len, prot, may_prot, flags, &backing, vm_file.as_ref(), mdwe, None, origin);
        drop(tree);
        drop(retired);
        // A replaced range is unmapped even when the insert then fails.
        super::complete_unmap_notices(notices);
        placed
    }

    /// The same insertion transaction with the VMA write guard supplied by a
    /// compound operation such as `mremap`. No nested lock acquisition is
    /// permitted while that operation owns the mm transaction.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn mmap_with_may_at_inner_locked(
        &self,
        tree: &mut VmaTree,
        retired: &mut crate::tree::RetiredVmas,
        notices: &mut super::UnmapNotices,
        placement: MmapPlacement,
        len: usize,
        prot: VmaProt,
        may_prot: VmaProt,
        flags: VmaFlags,
        backing: &VmaBacking,
        vm_file: Option<&VmaFileRef>,
        mdwe: MdweMode,
        source: Option<(&Vma, UserVirtAddr)>,
        origin: Origin,
    ) -> Result<UserVirtAddr, MmapError> {
        validate_len(len)?;
        // Linux `mmap_region`: `vm_flags |= mm->def_flags`, so an
        // `mlockall(MCL_FUTURE)` policy — including its `MCL_ONFAULT` half —
        // lands on every subsequently created VMA.
        let (future_locked, future_onfault) = self.mlock_future_policy();
        let flags = match (future_locked, future_onfault) {
            (false, _)    => flags,
            (true, false) => flags | VmaFlags::LOCKED,
            (true, true)  => flags | VmaFlags::LOCKED_MASK,
        };
        let len_u64 = len as u64;
        // The granule this mapping must START on. A mapping whose backing is
        // made of huge pages resolves through one block leaf per page, and a
        // leaf can only be installed on its own boundary — so an address off
        // that boundary is not a worse placement, it is an unusable one
        // (`hugetlb_get_unmapped_area`). Read from the backing, which is the
        // only thing that knows.
        // A caller may also require a coarser granule than the backing does;
        // the mapping must satisfy both, so the placement granule is whichever
        // is larger.
        let align = match backing {
            VmaBacking::File { backing, .. } => backing.huge_page_size().max(1),
            _ => 1,
        }.max(match placement {
            MmapPlacement::AdvisoryAligned { align, .. } => align.max(1),
            _ => 1,
        });
        let (start_va, replace_end) = self.place(tree, placement, len_u64, align)?;

        let end_va = end_of(start_va, len_u64)?;
        if !crate::mmap_hook::admit_mmap_addr(start_va.as_u64()) {
            return Err(Error::Access.into());
        }
        if let VmaBacking::File { backing, off } = backing {
            let mut setup = FileMmapSetup::new(start_va, end_va, off / hal::PAGE_SIZE_BYTES);
            if let Err(error) = backing.mmap_setup(&mut setup) {
                return Err(match error {
                    FileBackingError::Acces => Error::Access.into(),
                    FileBackingError::NoMem => Error::NoMem.into(),
                    // `mmap_setup` runs once, at map time, with nothing to
                    // retry into: a transient here is as unusable as an invalid
                    // one, so it takes the same answer rather than a silent
                    // success on a mapping that was never set up.
                    FileBackingError::Badf | FileBackingError::Inval | FileBackingError::Io
                    | FileBackingError::OpNotSupp | FileBackingError::Again => Error::Inval.into(),
                });
            }
        }
        match mdwe {
            MdweMode::Check => { self.mdwe_admit_new_mapping(prot)?; }
            MdweMode::Admitted(admission) => admission.validate(self, prot)?,
            MdweMode::Preserve => {}
        }
        // Linux `mmap_region`: MDWE precedes `mapping_map_writable`, and both
        // precede MAP_FIXED teardown. Hold the reservation until the rmap edge
        // is attached, excluding a concurrent `F_SEAL_WRITE` transaction.
        let _writable_reservation = match backing {
            VmaBacking::File { backing, .. }
                if flags.contains(VmaFlags::SHARED)
                    && may_prot.contains(VmaProt::WRITE) =>
            {
                backing.file_rmap().map(|rmap| rmap.reserve_writable()).transpose()?
            }
            _ => None,
        };
        if let Some(end) = replace_end {
            // Linux `__mmap_region`: MDWE precedes the MAP_FIXED teardown, so a
            // denied W+X request leaves the old mapping intact; so do a sealed
            // range and a part-way cut of an object that refuses splitting.
            // The teardown runs inside this write transaction: leaves cleared
            // while the old VMAs are in the tree, then detached, then the new
            // VMA inserted below. No concurrent mmap can be handed the range.
            self.replace_locked(tree, start_va, end.as_u64(), retired, notices)?;
        }
        let added = if let Some((original, old)) = source {
            let mut relocated = original.clone();
            relocated.anon_pgoff = original.anon_page_index(old).expect("validated remap source");
            relocated.start = start_va;
            relocated.end = end_va;
            relocated.backing = backing.clone();
            // mremap completes a tracking monitor's registration after moving
            // the PTEs. A nontracking monitor releases its old registration.
            relocated.uffd = None;
            relocated.flags = flags.difference(VmaFlags::UFFD_MASK);
            relocated
        } else {
            let mut vma = Vma::new_with_may(start_va, end_va, prot, may_prot, flags, backing.clone());
            vma.vm_file = vm_file.cloned();
            // An NT allocation's members carry its origin from birth, so the
            // insertion cannot merge one into a neighbour it does not belong to.
            vma.mapping_origin = match origin { Origin::None => None, Origin::Own(_) => Some(start_va), Origin::At(base) => Some(base) };
            if let Origin::Own(nt) = origin { vma.nt_protect = nt; }
            vma
        };
        tree.insert(added.clone()).map_err(|_| Error::Inval)?;
        self.accounting.add_vma(tree, &added);
        let (name, dev, ino, pgoff) = match &added.backing {
            VmaBacking::File { backing, off } => (
                backing.map_path().unwrap_or(&[]), backing.dev(), backing.ino(),
                *off / hal::PAGE_SIZE_BYTES,
            ),
            _ => (&[][..], 0, 0, 0),
        };
        crate::mmap_event::notify(
            start_va.as_u64(), len_u64, pgoff, added.prot, added.flags,
            name, dev, ino,
        );
        Ok(start_va)
    }
    /// The start one placement selects for `len` bytes on an `align` granule,
    /// and the end of the range a replacing placement clears. # C: O(log N) hint; O(N) hole search
    pub(super) fn place(&self, tree: &VmaTree, placement: MmapPlacement, len_u64: u64, align: u64)
        -> Result<(UserVirtAddr, Option<UserVirtAddr>), MmapError> {
        let aligned_for_backing = |h: UserVirtAddr| h.as_u64() & (align - 1) == 0;

        let (start_va, replace_end) = match placement {
            MmapPlacement::Fixed(h) => {
                validate_aligned(h)?;
                if !aligned_for_backing(h) { return Err(Error::Inval.into()); }
                let end = end_of(h, len_u64)?;
                (h, Some(end))
            }
            MmapPlacement::FixedNoReplace(h) => {
                validate_aligned(h)?;
                if !aligned_for_backing(h) { return Err(Error::Inval.into()); }
                let end = end_of(h, len_u64)?;
                if !hole_clear(tree, h, end) { return Err(MmapError::Exists); }
                (h, None)
            }
            MmapPlacement::ReplacePlaceholder(h) => {
                validate_aligned(h)?;
                if !aligned_for_backing(h) { return Err(Error::Inval.into()); }
                let end = end_of(h, len_u64)?;
                if !super::ops::free_placeholder_exact(tree, h, end) { return Err(MmapError::Exists); }
                (h, Some(end))
            }
            MmapPlacement::Advisory(hint) | MmapPlacement::AdvisoryAligned { hint, .. } => {
                let from_hint = match hint {
                    Some(h) if is_aligned(h) && aligned_for_backing(h) => {
                        end_of(h, len_u64).ok().and_then(|end| {
                            if hole_clear(tree, h, end) { Some(h) } else { None }
                        })
                    }
                    _ => None,
                };
                let start = match from_hint {
                    Some(h) => h,
                    None => self.unmapped_area_aligned(tree, len_u64, align).ok_or(Error::NoMem)?,
                };
                (start, None)
            }
        };
        Ok((start_va, replace_end))
    }
}
