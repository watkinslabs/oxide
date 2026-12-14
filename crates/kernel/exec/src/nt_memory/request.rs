//! Virtual-memory allocation admission: which requests are refused before the
//! address space changes, the operation an allocation type selects, and the
//! address limit a zero-bits argument puts on a region the kernel places.
//!
//! Refusal order, each ending the call:
//! | step | condition | refusal |
//! |---|---|---|
//! | 1 | size 0 | `InvalidParameter` |
//! | 2 | zero bits in 22..=31, or in 33..`ALLOCATION_GRANULARITY - 1` | `InvalidParameter3` |
//! | 3 | type bit outside the service's mask | `InvalidParameter` |
//! | 4 | supplied base below `LOWEST_USER_ADDRESS`, range wraps, or ends past `USER_VA_END` | `InvalidParameter` |
//! | 5 | none of commit/reserve/reset, or replace-placeholder without reserve | `InvalidParameter` |
//! | 6 | physical with commit or reset; large pages unaligned or without commit | `InvalidParameter` |
//! | 7 | large pages otherwise | `PrivilegeNotHeld` |
//! | 8 | reserve-placeholder with a protection other than no-access | `InvalidParameter` |
//!
//! | type, base | operation |
//! |---|---|
//! | reserve set, or no base | new region at base (granule-rounded) or placed; committed iff commit set |
//! | reset, base given | contents of `[base, base+size)` in one region may be discarded |
//! | otherwise | commit `[base, base+size)` (page-rounded) inside one region |
use super::{ALLOCATION_GRANULARITY, PAGE};

pub const MEM_COMMIT: u32 = 0x0000_1000;
pub const MEM_RESERVE: u32 = 0x0000_2000;
pub const MEM_REPLACE_PLACEHOLDER: u32 = 0x0000_4000;
pub const MEM_RESERVE_PLACEHOLDER: u32 = 0x0004_0000;
pub const MEM_RESET: u32 = 0x0008_0000;
pub const MEM_TOP_DOWN: u32 = 0x0010_0000;
pub const MEM_WRITE_WATCH: u32 = 0x0020_0000;
pub const MEM_PHYSICAL: u32 = 0x0040_0000;
pub const MEM_LARGE_PAGES: u32 = 0x2000_0000;
/// Type bits the plain allocation service admits.
pub const ALLOCATE_TYPE_MASK: u32 = MEM_COMMIT | MEM_RESERVE | MEM_RESET | MEM_TOP_DOWN
    | MEM_PHYSICAL | MEM_LARGE_PAGES | MEM_WRITE_WATCH;
/// Type bits the extended allocation service admits: the plain set plus the
/// two placeholder bits.
pub const ALLOCATE_EX_TYPE_MASK: u32 = ALLOCATE_TYPE_MASK | MEM_RESERVE_PLACEHOLDER | MEM_REPLACE_PLACEHOLDER;
/// Lowest address any region may occupy: the first allocation granule is
/// never handed out.
pub const LOWEST_USER_ADDRESS: u64 = ALLOCATION_GRANULARITY;
/// Minimum size and alignment of a large-page allocation.
pub const LARGE_PAGE_MINIMUM: u64 = 0x20_0000;
/// Zero-bits values from here up to 31 name more leading zero bits than a
/// 64-bit address space can place in.
pub const ZERO_BITS_MAX: u64 = 21;
const PAGE_NOACCESS: u32 = 0x01;

/// Why an allocation was refused before any address-space change; the syscall
/// boundary owns the status words.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AllocRefusal { InvalidParameter, InvalidParameter3, PrivilegeNotHeld }

/// What an admitted allocation does.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AllocOp {
    /// A new region; `base` None lets the kernel place it at or below `limit`.
    Region { base: Option<u64>, committed: bool, top_down: bool, write_watch: bool, placeholder: bool, replace_placeholder: bool },
    /// Commit pages inside an existing region.
    Commit { base: u64 },
    /// Mark the contents of pages inside an existing region discardable.
    Reset { base: u64 },
}

/// One admitted allocation: the operation, its page-covered size, and the
/// highest address a kernel-placed region may end at (0: no limit).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AllocRequest {
    pub op: AllocOp,
    pub size: u64,
    pub limit: u64,
    /// Optional bounds and alignment supplied by NtAllocateVirtualMemoryEx.
    /// Zero means the corresponding default (the normal user range or the
    /// allocation-granularity alignment).
    pub lowest: u64,
    pub highest: u64,
    pub alignment: u64,
}

/// The highest address a region placed under `zero_bits` may occupy; 0 means
/// no limit. Below 32 the value counts leading zero bits above bit 31; from 32
/// up it is a mask whose leading zeros are the ones that matter. # C: O(1)
pub fn zero_bits_limit(zero_bits: u64) -> u64 {
    if zero_bits == 0 { return 0; }
    let shift = if zero_bits < 32 { 32 + zero_bits as u32 } else { zero_bits.leading_zeros() };
    if shift >= 64 { 0 } else { u64::MAX >> shift }
}

/// Admit one allocation request. `base` is the caller's in/out base word,
/// `size` its size word, `extended` selects the extended service's type mask.
/// # C: O(1)
pub fn admit(zero_bits: u64, base: u64, size: u64, alloc_type: u32, protect: u32, extended: bool)
    -> Result<AllocRequest, AllocRefusal> {
    use AllocRefusal::*;
    if size == 0 { return Err(InvalidParameter); }
    if zero_bits > ZERO_BITS_MAX && zero_bits < 32 { return Err(InvalidParameter3); }
    if zero_bits > 32 && zero_bits < ALLOCATION_GRANULARITY - 1 { return Err(InvalidParameter3); }
    let mask = if extended { ALLOCATE_EX_TYPE_MASK } else { ALLOCATE_TYPE_MASK };
    if alloc_type & !mask != 0 { return Err(InvalidParameter); }
    let page = PAGE as u64;
    let reserving = alloc_type & MEM_RESERVE != 0;
    let (start, size) = if base != 0 {
        let floor = if reserving && alloc_type & MEM_REPLACE_PLACEHOLDER == 0 { ALLOCATION_GRANULARITY } else { page };
        let start = base & !(floor - 1);
        let end = base.checked_add(size).and_then(|end| end.checked_add(page - 1)).ok_or(InvalidParameter)? & !(page - 1);
        if start < LOWEST_USER_ADDRESS || end <= start || end > hal::USER_VA_END { return Err(InvalidParameter); }
        (Some(start), end - start)
    } else {
        (None, size.checked_add(page - 1).ok_or(InvalidParameter)? & !(page - 1))
    };
    if alloc_type & (MEM_COMMIT | MEM_RESERVE | MEM_RESET) == 0
        || (alloc_type & MEM_REPLACE_PLACEHOLDER != 0 && !reserving) { return Err(InvalidParameter); }
    match alloc_type & (MEM_PHYSICAL | MEM_LARGE_PAGES) {
        MEM_PHYSICAL => if alloc_type & (MEM_COMMIT | MEM_RESET) != 0 { return Err(InvalidParameter); },
        MEM_LARGE_PAGES => {
            if size & (LARGE_PAGE_MINIMUM - 1) != 0 || alloc_type & MEM_COMMIT == 0 { return Err(InvalidParameter); }
            return Err(PrivilegeNotHeld);
        }
        both if both == MEM_PHYSICAL | MEM_LARGE_PAGES => if size & (ALLOCATION_GRANULARITY - 1) != 0 { return Err(InvalidParameter); },
        _ => {}
    }
    if alloc_type & MEM_RESERVE_PLACEHOLDER != 0 && protect != PAGE_NOACCESS { return Err(InvalidParameter); }
    let op = match start {
        None => AllocOp::Region { base: None, committed: alloc_type & MEM_COMMIT != 0, top_down: alloc_type & MEM_TOP_DOWN != 0,
            write_watch: alloc_type & MEM_WRITE_WATCH != 0, placeholder: alloc_type & MEM_RESERVE_PLACEHOLDER != 0,
            replace_placeholder: alloc_type & MEM_REPLACE_PLACEHOLDER != 0 },
        Some(start) if reserving => AllocOp::Region { base: Some(start), committed: alloc_type & MEM_COMMIT != 0, top_down: false,
            write_watch: alloc_type & MEM_WRITE_WATCH != 0, placeholder: alloc_type & MEM_RESERVE_PLACEHOLDER != 0,
            replace_placeholder: alloc_type & MEM_REPLACE_PLACEHOLDER != 0 },
        Some(start) if alloc_type & MEM_RESET != 0 => AllocOp::Reset { base: start },
        Some(start) => AllocOp::Commit { base: start },
    };
    // A supplied base is never moved, so the zero-bits limit only bounds a
    // region the kernel places.
    Ok(AllocRequest {
        op,
        size,
        limit: if base == 0 { zero_bits_limit(zero_bits) } else { 0 },
        lowest: 0,
        highest: 0,
        alignment: 0,
    })
}

/// Attach an address-requirements placement constraint to a newly placed
/// region. The extended parameter owner validates the values before calling
/// this method, so this remains a pure request transformation.
pub fn with_address_requirements(mut request: AllocRequest, lowest: u64, highest: u64, alignment: u64) -> AllocRequest {
    request.lowest = lowest;
    request.highest = highest;
    request.alignment = alignment;
    request
}
