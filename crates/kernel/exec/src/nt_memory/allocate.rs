//! Execution of an admitted allocation (`request::admit`) and of a protection
//! change, each against the one region the range names.
//!
//! Protection-change order, each refusal ending the call:
//! | step | condition | result |
//! |---|---|---|
//! | 1 | no region contains the first page, or the range passes its end | `InvalidParameter` |
//! | 2 | a page in the range is reserved, not committed | `NotCommitted` |
//! | 3 | the protection exceeds what the region admits | `InvalidParameter` |
use hal::UserVirtAddr;
use vmm::{AddressSpace, VmaFlags, VmaProt};

use super::request::{AllocOp, AllocRequest};
use super::{allocate_with_write_watch, commit, placement, NtAllocation, NtStatus};

/// Carry out `req` with the translated page protection; `protection` is
/// unread by a reset, which keeps the pages' own. # C: O(N_vmas) placed below
/// a limit, else as the common VMM's placement or commit
pub fn allocate_virtual(as_: &AddressSpace, req: AllocRequest, protection: VmaProt) -> Result<NtAllocation, NtStatus> {
    let size = usize::try_from(req.size).map_err(|_| NtStatus::InvalidParameter)?;
    match req.op {
        // Placeholder regions need a VMM marker this kernel does not carry.
        AllocOp::Region { placeholder: true, .. } | AllocOp::Region { replace_placeholder: true, .. } => Err(NtStatus::InvalidParameter),
        AllocOp::Region { base: Some(base), committed, write_watch, .. } => {
            let base = UserVirtAddr::new(base).ok_or(NtStatus::InvalidParameter)?;
            allocate_with_write_watch(as_, Some(base), size, protection, committed, write_watch)
        }
        AllocOp::Region { base: None, committed, write_watch, top_down, .. } if req.limit != 0 =>
            placement::allocate_below(as_, req.limit, size, protection, committed, write_watch, top_down),
        AllocOp::Region { base: None, committed, write_watch, .. } => allocate_with_write_watch(as_, None, size, protection, committed, write_watch),
        AllocOp::Commit { base } => {
            let base = UserVirtAddr::new(base).ok_or(NtStatus::NotMapped)?;
            commit::commit(as_, base, size, protection)?;
            Ok(NtAllocation { base, size, protection, reserved: false })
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

/// Change the protection of `[base, base+size)` (page-aligned) and return the
/// first page's previous protection, in the order the module table gives.
/// # C: O(K log N_vmas + pages)
pub fn protect_virtual(as_: &AddressSpace, base: UserVirtAddr, size: usize, protection: VmaProt) -> Result<VmaProt, NtStatus> {
    let region = as_.nt_region(base).ok_or(NtStatus::InvalidParameter)?;
    let end = base.as_u64().checked_add(size as u64).ok_or(NtStatus::InvalidParameter)?;
    if end > region.end.as_u64() { return Err(NtStatus::InvalidParameter); }
    let mut cursor = base.as_u64();
    while cursor < end {
        let vma = UserVirtAddr::new(cursor).and_then(|va| as_.find_vma(va)).ok_or(NtStatus::InvalidParameter)?;
        if vma.flags.contains(VmaFlags::NT_RESERVED) { return Err(NtStatus::NotCommitted); }
        cursor = vma.end.as_u64();
    }
    super::protect(as_, base, size, protection).map_err(|_| NtStatus::InvalidParameter)
}
