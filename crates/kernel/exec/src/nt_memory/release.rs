//! Virtual-memory free: release and decommit of private NT allocations. The
//! allocation (`vmm::NtRegion`) is the unit every check is made against, not
//! the VMA the address lands in: a commit or protection change splits one
//! allocation into several VMAs and never ends it.
//!
//! Decision order, each refusal ending the call:
//! | step | condition | result |
//! |---|---|---|
//! | 1 | base rounds to page zero | `InvalidParameter` |
//! | 2 | no allocation contains base | `MemoryNotAllocated` |
//! | 3 | allocation is a section or image view | `InvalidParameter` |
//! | 4 | size 0 and base is not the allocation base | `FreeVmNotAtBase` |
//! | 5 | range passes the allocation end, no coalesce bit | `UnableToFreeVm` |
//! | 6 | free type outside the table below | `InvalidParameter` |
//!
//! | free type | operation |
//! |---|---|
//! | `MEM_DECOMMIT` | range (size 0: whole allocation) becomes reserved, frames dropped |
//! | `MEM_RELEASE` | range (size 0: whole allocation) unmapped; a remainder after it is re-based |
//! | `MEM_RELEASE \| MEM_PRESERVE_PLACEHOLDER` | size 0: `InvalidParameter3`; not from a placeholder, or the whole of a free one: `ConflictingAddresses`; else the range becomes a free placeholder of its own, frames dropped, a remainder after it re-based |
//! | `MEM_RELEASE \| MEM_COALESCE_PLACEHOLDERS` | size 0: `InvalidParameter3`; base not the allocation base, or not two or more free placeholders tiling the range exactly: `ConflictingAddresses`; else one placeholder based at base |
//! | `MEM_COALESCE_PLACEHOLDERS` | `InvalidParameter4` |

use hal::UserVirtAddr;
use vmm::AddressSpace;

use super::PAGE;

pub const MEM_COALESCE_PLACEHOLDERS: u32 = 0x0000_0001;
pub const MEM_PRESERVE_PLACEHOLDER: u32 = 0x0000_0002;
pub const MEM_DECOMMIT: u32 = 0x0000_4000;
pub const MEM_RELEASE: u32 = 0x0000_8000;

/// Why a free was refused; the syscall boundary owns the status words.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FreeRefusal {
    InvalidParameter, InvalidParameter3, InvalidParameter4, MemoryNotAllocated,
    FreeVmNotAtBase, UnableToFreeVm, ConflictingAddresses,
}

/// Page-round a caller's base and size the way the free reports them back:
/// the base down to its page, a nonzero size up to cover the last page the
/// unrounded range touched. # C: O(1)
fn round_range(addr: u64, size: u64) -> Option<(u64, u64)> {
    let mask = PAGE as u64 - 1;
    let size = if size == 0 { 0 } else { size.checked_add(addr & mask)?.checked_add(mask)? & !mask };
    Some((addr & !mask, size))
}

/// Free or decommit part or all of one private allocation in `as_` and return
/// the page-rounded base and size the caller's two in/out words receive.
/// # C: O(K + log N) lookup plus the unmap or reprotect of the range
pub fn free_virtual(as_: &AddressSpace, addr: u64, size: u64, free_type: u32)
    -> Result<(UserVirtAddr, usize), FreeRefusal> {
    let requested_addr = addr;
    let (base, size) = round_range(addr, size).ok_or(FreeRefusal::InvalidParameter)?;
    if base == 0 { return Err(FreeRefusal::InvalidParameter); }
    let base = UserVirtAddr::new(base).ok_or(FreeRefusal::MemoryNotAllocated)?;
    let region = as_.nt_region(base).ok_or(FreeRefusal::MemoryNotAllocated)?;
    if !region.private { return Err(FreeRefusal::InvalidParameter); }
    if size == 0 && base != region.start { return Err(FreeRefusal::FreeVmNotAtBase); }
    let room = region.end.as_u64() - base.as_u64();
    if room < size && free_type & MEM_COALESCE_PLACEHOLDERS == 0 { return Err(FreeRefusal::UnableToFreeVm); }
    let len = if size == 0 { room } else { size } as usize;
    match free_type {
        MEM_DECOMMIT => {
            as_.decommit_reserved(base, len).map_err(|_| FreeRefusal::InvalidParameter)?;
            crate::nt_unmap::discard_range(as_, base, len).map_err(|_| FreeRefusal::InvalidParameter)?;
            Ok((base, size as usize))
        }
        MEM_RELEASE => {
            crate::nt_unmap::unmap_range(as_, base, len).map_err(|_| FreeRefusal::InvalidParameter)?;
            if region.write_watch { as_.unregister_write_watch(base.as_u64(), len); }
            let end = base.as_u64() + len as u64;
            if end < region.end.as_u64() {
                // A remainder after the freed range is an allocation based
                // where it begins; one before it keeps the original base.
                let tail = UserVirtAddr::new(end).ok_or(FreeRefusal::InvalidParameter)?;
                as_.retag_mapping_origin(tail, region.end, tail);
            }
            // An exact allocation-base release keeps the zero sentinel in
            // the in/out size word. An interior address rounded down to that
            // base reports the released extent, as native callers use that
            // result to discover the page-covered range.
            let reported = if size != 0 || requested_addr == base.as_u64() { size as usize } else { len };
            Ok((base, reported))
        }
        t if t == MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER => {
            if size == 0 { return Err(FreeRefusal::InvalidParameter3); }
            let end = base.as_u64() + len as u64;
            if !region.placeholder || (region.free_placeholder && base == region.start && end == region.end.as_u64()) {
                return Err(FreeRefusal::ConflictingAddresses);
            }
            let end = UserVirtAddr::new(end).ok_or(FreeRefusal::InvalidParameter)?;
            let noaccess = vmm::NtProtect::both(super::protection::PAGE_NOACCESS);
            as_.nt_preserve_placeholder(base, end, region.end, noaccess).map_err(|_| FreeRefusal::ConflictingAddresses)?;
            crate::nt_unmap::discard_range(as_, base, len).map_err(|_| FreeRefusal::InvalidParameter)?;
            if region.write_watch { as_.unregister_write_watch(base.as_u64(), len); }
            Ok((base, len))
        }
        t if t == MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS => {
            if size == 0 { return Err(FreeRefusal::InvalidParameter3); }
            if base != region.start { return Err(FreeRefusal::ConflictingAddresses); }
            let end = base.as_u64().checked_add(len as u64).and_then(UserVirtAddr::new).ok_or(FreeRefusal::ConflictingAddresses)?;
            as_.nt_coalesce_placeholders(base, end).map_err(|_| FreeRefusal::ConflictingAddresses)?;
            Ok((base, len))
        }
        MEM_COALESCE_PLACEHOLDERS => Err(FreeRefusal::InvalidParameter4),
        _ => Err(FreeRefusal::InvalidParameter),
    }
}
