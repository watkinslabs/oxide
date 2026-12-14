//! Execution of an admitted allocation (`request::admit`) and of a protection
//! change, each against the one region the range names.
//!
//! Protection-change order, each refusal ending the call:
//! | step | condition | result |
//! |---|---|---|
//! | 1 | no region contains the first page, or the range passes its end | `InvalidParameter` |
//! | 2 | a page in the range is reserved, not committed | `NotCommitted` |
//! | 3 | private memory asked for write-copy, or a view for access outside its allocation protection | `InvalidPageProtection` |
//! | 4 | the protection exceeds the region's mapping rights | `InvalidParameter` |
//!
//! Replacing a placeholder (reserve with the replace bit): no region at the
//! base is `InvalidParameter`; a range other than one whole free placeholder
//! is `ConflictingAddresses`; a region that is not a free placeholder is
//! `InvalidParameter`.
use hal::UserVirtAddr;
use vmm::{AddressSpace, MmapPlacement, VmaFlags, VmaProt};

use super::protection::{self, PageProtection};
use super::request::{AllocOp, AllocRequest};
use super::{allocate_region, allocate_with_write_watch, commit, placement, NtAllocation, NtStatus};

/// Carry out `req` with the validated page protection; `protection` is
/// unread by a reset, which keeps the pages' own. # C: O(N_vmas) placed below
/// a limit, else as the common VMM's placement or commit
pub fn allocate_virtual(as_: &AddressSpace, req: AllocRequest, protection: PageProtection) -> Result<NtAllocation, NtStatus> {
    let size = usize::try_from(req.size).map_err(|_| NtStatus::InvalidParameter)?;
    match req.op {
        AllocOp::Region { replace_placeholder: true, base, committed, write_watch, .. } => {
            let base = base.and_then(UserVirtAddr::new).ok_or(NtStatus::InvalidParameter)?;
            super::placeholder::check_replace(as_, base, size)?;
            let extra = VmaFlags::NT_PLACEHOLDER | if write_watch { VmaFlags::NT_WRITE_WATCH } else { VmaFlags::empty() };
            allocate_region(as_, MmapPlacement::ReplacePlaceholder(base), size, protection, committed, extra)
        }
        AllocOp::Region { placeholder: true, base, .. } => {
            let placement = match base.map(UserVirtAddr::new) {
                Some(Some(base)) => MmapPlacement::FixedNoReplace(base),
                Some(None) => return Err(NtStatus::InvalidParameter),
                None => MmapPlacement::AdvisoryAligned { hint: None, align: super::ALLOCATION_GRANULARITY },
            };
            allocate_region(as_, placement, size, protection, false, VmaFlags::NT_PLACEHOLDER | VmaFlags::NT_FREE_PLACEHOLDER)
        }
        AllocOp::Region { base: Some(base), committed, write_watch, .. } => {
            let base = UserVirtAddr::new(base).ok_or(NtStatus::InvalidParameter)?;
            allocate_with_write_watch(as_, Some(base), size, protection, committed, write_watch)
        }
        AllocOp::Region { base: None, committed, write_watch, top_down, .. } if req.limit != 0 =>
            placement::allocate_below(as_, req.limit, size, protection, committed, write_watch, top_down),
        AllocOp::Region { base: None, committed, write_watch, .. } if req.alignment != 0 =>
            placement::allocate_with_requirements(as_, req.lowest, req.highest, req.alignment,
                size, protection, committed, write_watch),
        AllocOp::Region { base: None, committed, write_watch, .. } => allocate_with_write_watch(as_, None, size, protection, committed, write_watch),
        AllocOp::Commit { base } => {
            let base = UserVirtAddr::new(base).ok_or(NtStatus::NotMapped)?;
            commit::commit(as_, base, size, protection)?;
            Ok(NtAllocation { base, size, protection: protection.prot, reserved: false })
        }
        AllocOp::Reset { base } => {
            let base = reset(as_, base, req.size)?;
            Ok(NtAllocation { base, size, protection: VmaProt::empty(), reserved: false })
        }
    }
}

/// Declare the contents of `[base, base+size)` inside one region no longer
/// needed. Private pages are dropped and read back as zero; a section view
/// keeps its contents, which the declaration permits. # C: O(pages)
pub fn reset(as_: &AddressSpace, base: u64, size: u64) -> Result<UserVirtAddr, NtStatus> {
    let start = UserVirtAddr::new(base).ok_or(NtStatus::NotMapped)?;
    let region = as_.nt_region(start).ok_or(NtStatus::NotMapped)?;
    let end = base.checked_add(size).ok_or(NtStatus::NotMapped)?;
    if end > region.end.as_u64() { return Err(NtStatus::NotMapped); }
    if region.private {
        crate::nt_unmap::discard_range(as_, start, size as usize).map_err(|_| NtStatus::InvalidParameter)?;
    }
    Ok(start)
}

/// The word `protection` records over pages of the region whose first VMA is
/// `first`, refused as the module table gives: write-copy in private memory,
/// or access outside a view's allocation protection. # C: O(1)
pub(super) fn admit_protection(first: &vmm::Vma, protection: PageProtection) -> Result<PageProtection, NtStatus> {
    let image = first.flags.contains(VmaFlags::NT_IMAGE_VIEW);
    if !first.flags.intersects(VmaFlags::NT_SECTION_VIEW | VmaFlags::NT_IMAGE_VIEW) {
        return if protection.write_copy() { Err(NtStatus::InvalidPageProtection) } else { Ok(protection) };
    }
    let protection = if image { protection.for_image() } else { protection };
    let alloc = protection::allocation_word(first.nt_protect, first.may_prot, image) as u8;
    if protection::view_admits(alloc, protection.word) { Ok(protection) } else { Err(NtStatus::InvalidPageProtection) }
}

/// Change the protection of `[base, base+size)` (page-aligned) and return the
/// first page's previous protection word, in the order the module table
/// gives. # C: O(K log N_vmas + pages)
pub fn protect_virtual(as_: &AddressSpace, base: UserVirtAddr, size: usize, protection: PageProtection) -> Result<u32, NtStatus> {
    let region = as_.nt_region(base).ok_or(NtStatus::InvalidParameter)?;
    let end = base.as_u64().checked_add(size as u64).ok_or(NtStatus::InvalidParameter)?;
    if end > region.end.as_u64() { return Err(NtStatus::InvalidParameter); }
    let first = as_.find_vma(base).ok_or(NtStatus::InvalidParameter)?;
    let mut cursor = base.as_u64();
    while cursor < end {
        let vma = UserVirtAddr::new(cursor).and_then(|va| as_.find_vma(va)).ok_or(NtStatus::InvalidParameter)?;
        if vma.flags.contains(VmaFlags::NT_RESERVED) { return Err(NtStatus::NotCommitted); }
        cursor = vma.end.as_u64();
    }
    let protection = admit_protection(&first, protection)?;
    let image = first.flags.contains(VmaFlags::NT_IMAGE_VIEW);
    let (old, word) = as_.mprotect_region(base, size, protection.prot, protection.word).map_err(|_| NtStatus::InvalidParameter)?;
    Ok(protection::page_word(vmm::NtProtect { page: word, alloc: 0 }, old, image))
}
