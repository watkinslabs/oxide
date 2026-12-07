//! Placeholder admission shared by private allocation and section views.
//!
//! | step | condition | result |
//! |---|---|---|
//! | 1 | no region at the base | `InvalidParameter` |
//! | 2 | range is not exactly one whole region | `ConflictingAddresses` |
//! | 3 | region is not a free placeholder | `InvalidParameter` |
//!
//! Unmapping a view with the preserve bit: a view not born from a placeholder
//! is `ConflictingAddresses`; otherwise its extent becomes a free placeholder.
use hal::UserVirtAddr;
use vmm::{AddressSpace, MmapPlacement, VmaFlags};

use super::protection::PAGE_NOACCESS;
use super::{allocate_region, NtStatus, PageProtection};

/// Admit replacing `[base, base+size)` per the module table. # C: O(K + log N_vmas)
pub fn check_replace(as_: &AddressSpace, base: UserVirtAddr, size: usize) -> Result<(), NtStatus> {
    let region = as_.nt_region(base).ok_or(NtStatus::InvalidParameter)?;
    if region.start != base || region.end.as_u64() - base.as_u64() != size as u64 { return Err(NtStatus::ConflictingAddresses); }
    if !region.free_placeholder { return Err(NtStatus::InvalidParameter); }
    Ok(())
}

/// Flags a view replacing a placeholder carries beside its own. # C: O(1)
pub const VIEW_PLACEHOLDER: VmaFlags = VmaFlags::NT_PLACEHOLDER;

/// Whether a view whose first VMA carries `flags` may be returned to a
/// placeholder. # C: O(1)
pub fn view_preservable(flags: VmaFlags) -> bool { flags.contains(VmaFlags::NT_PLACEHOLDER) }

/// Put a free placeholder over `[start, start+len)` after its view was
/// unmapped. # C: O(log N_vmas)
pub fn restore_free(as_: &AddressSpace, start: UserVirtAddr, len: usize) -> Result<(), NtStatus> {
    let noaccess = PageProtection::from_word(PAGE_NOACCESS as u32)?;
    allocate_region(as_, MmapPlacement::FixedNoReplace(start), len, noaccess, false,
        VmaFlags::NT_PLACEHOLDER | VmaFlags::NT_FREE_PLACEHOLDER).map(|_| ())
}
