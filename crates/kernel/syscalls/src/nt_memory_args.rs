// Argument shape of the virtual-memory and section services: which frame word
// carries which declared argument, which of them are ULONG rather than
// pointer-sized, and which values the services refuse. The decisions stay here,
// ungated, so each one is answerable by a test rather than by a boot.
//
// A stub stores a ULONG argument into a frame word with a 32-bit store, so the
// word's upper half keeps whatever the frame held before the call. Every ULONG
// read out of a frame word is therefore the low half alone, and a refusal of
// the whole word refuses calls no caller made.

use crate::nt_ulong::ulong;

// Stack word indexes of the arguments that do not fit the four register words,
// in each service's declared argument order.
pub const MAP_VIEW_COMMIT_SIZE_ARG: usize = 4;
pub const MAP_VIEW_OFFSET_ARG: usize = 5;
pub const MAP_VIEW_SIZE_ARG: usize = 6;
pub const MAP_VIEW_INHERIT_ARG: usize = 7;
pub const MAP_VIEW_ALLOCATION_TYPE_ARG: usize = 8;
pub const MAP_VIEW_PROTECT_ARG: usize = 9;
pub const MAP_VIEW_EX_ALLOCATION_TYPE_ARG: usize = 5;
pub const MAP_VIEW_EX_PROTECT_ARG: usize = 6;
pub const MAP_VIEW_EX_PARAMETERS_ARG: usize = 7;
pub const MAP_VIEW_EX_COUNT_ARG: usize = 8;
pub const CREATE_SECTION_EX_PARAMETERS_ARG: usize = 7;
pub const CREATE_SECTION_EX_COUNT_ARG: usize = 8;
pub const ALLOCATE_EX_PARAMETERS_ARG: usize = 5;
pub const ALLOCATE_EX_COUNT_ARG: usize = 6;
pub const SET_INFORMATION_MEMORY_LENGTH_ARG: usize = 5;

pub const STATUS_SUCCESS: u64 = 0;
pub const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
pub const STATUS_INVALID_PARAMETER_2: u64 = 0xc000_00f0;
pub const STATUS_INVALID_PARAMETER_3: u64 = 0xc000_00f1;
pub const STATUS_INVALID_PARAMETER_4: u64 = 0xc000_00f2;
pub const STATUS_INVALID_PARAMETER_5: u64 = 0xc000_00f3;
pub const STATUS_INVALID_PARAMETER_6: u64 = 0xc000_00f4;
pub const STATUS_INVALID_PARAMETER_9: u64 = 0xc000_00f7;
pub const ALLOCATION_GRANULARITY: u64 = 0x1_0000;

/// A supplied base is incompatible with any non-default address requirement;
/// zero low/high/alignment values preserve the ordinary fixed-base form.
/// # C: O(1)
pub const fn address_requirements_base_refused(base: u64, lowest: u64, highest: u64, alignment: u64) -> bool {
    base != 0 && (lowest != 0 || highest != 0 || alignment != 0)
}

/// A view whose base is rounded to the page instead of the allocation
/// granularity; only a 32-bit address space offers it.
pub const AT_ROUND_TO_PAGE: u32 = 0x4000_0000;

/// Extended parameters a caller supplied. A count of zero is the whole of the
/// contract this kernel answers for, and it leaves the array unread: the
/// pointer beside a zero count names nothing, so it is not grounds to refuse.
/// # C: O(1)
pub fn extended_parameters_admitted(_parameters: u64, count: u64) -> bool { ulong(count) == 0 }

/// Validate the small extended-parameter subset the native VM owner can
/// consume. Attribute-flags entries with no flags are a real no-op; duplicate
/// types and every unowned type remain refused before allocation begins.
#[cfg(target_os = "oxide-kernel")]
pub fn extended_parameters_user(parameters: u64, count: u64) -> Result<Option<(u64, u64, u64)>, ()> {
    let count = ulong(count) as usize;
    if count == 0 { return Ok(None); }
    if parameters == 0 || count > 16 { return Err(()); }
    let mut seen = 0u32;
    let mut requirements = None;
    for index in 0..count {
        let Some(offset) = (index as u64).checked_mul(16) else { return Err(()); };
        let Some(address) = parameters.checked_add(offset) else { return Err(()); };
        let Ok(header) = uaccess::get_user_u64(address) else { return Err(()); };
        let Some(value_address) = address.checked_add(8) else { return Err(()); };
        let Ok(value) = uaccess::get_user_u64(value_address) else { return Err(()); };
        let kind = (header & 0xff) as u32;
        if seen & (1 << kind) != 0 { return Err(()); }
        if kind == 5 {
            if value != 0 { return Err(()); }
        } else if kind == 1 {
            if value == 0 { return Err(()); }
            let Ok(lowest) = uaccess::get_user_u64(value) else { return Err(()); };
            let Ok(highest) = uaccess::get_user_u64(value + 8) else { return Err(()); };
            let Ok(alignment) = uaccess::get_user_u64(value + 16) else { return Err(()); };
            if (alignment != 0 && (alignment < ALLOCATION_GRANULARITY || !alignment.is_power_of_two())) || alignment > hal::USER_VA_END
                || (lowest != 0 && lowest >= hal::USER_VA_END)
                || (highest != 0 && highest >= hal::USER_VA_END)
                || (lowest != 0 && lowest & 0xffff != 0)
                || (highest != 0 && (highest + 1) & 0xfff != 0)
                || (lowest != 0 && highest != 0 && lowest > highest) { return Err(()); }
            // Preserve zero: it means the caller left alignment unspecified.
            // Placement supplies allocation-granularity alignment only when
            // it is actually selecting a new address.
            requirements = Some((lowest, highest, alignment));
        } else { return Err(()); }
        seen |= 1 << kind;
    }
    Ok(requirements)
}

#[cfg(target_os = "oxide-kernel")]
pub fn extended_parameters_admitted_user(parameters: u64, count: u64) -> bool {
    extended_parameters_user(parameters, count).is_ok()
}

/// The allocation type a view is mapped with, from its frame word. # C: O(1)
pub fn allocation_type(raw: u64) -> u32 { ulong(raw) as u32 }

/// Whether an allocation type refuses the mapping outright, and with which
/// status. A 64-bit address space has no page-rounded view, and the two
/// services name a different argument for it. # C: O(1)
pub fn map_view_allocation_type_refusal(raw: u64, extended: bool) -> Option<u64> {
    if allocation_type(raw) & AT_ROUND_TO_PAGE == 0 { return None; }
    Some(if extended { STATUS_INVALID_PARAMETER } else { STATUS_INVALID_PARAMETER_9 })
}

/// Information classes the virtual-memory set service answers for.
pub const VM_PREFETCH_INFORMATION: u32 = 0;
pub const VM_PAGE_DIRTY_STATE_INFORMATION: u32 = 3;
/// One `VirtualAddress`/`NumberOfBytes` pair.
pub const MEMORY_RANGE_ENTRY_BYTES: u64 = 16;
/// The word every answered class takes as its information buffer.
pub const VM_INFORMATION_BYTES: u64 = 4;

/// The refusal ladder the virtual-memory set service answers before it reads
/// a single range, in the order the arguments are declared: an unanswered
/// class names the class argument, a missing information buffer and a length
/// that is not one word name theirs, and only then is an empty range array
/// refused. The page-dirty class needs a write-exception owner this kernel
/// does not have, so it is refused as unsupported rather than answered.
/// # C: O(1)
pub fn set_information_refusal(class: u64, count: u64, ptr: u64, length: u64) -> Option<u64> {
    let class = ulong(class) as u32;
    if class == VM_PAGE_DIRTY_STATE_INFORMATION { return Some(STATUS_NOT_SUPPORTED); }
    if class != VM_PREFETCH_INFORMATION { return Some(STATUS_INVALID_PARAMETER_2); }
    if ptr == 0 { return Some(STATUS_INVALID_PARAMETER_5); }
    if ulong(length) as u64 != VM_INFORMATION_BYTES { return Some(STATUS_INVALID_PARAMETER_6); }
    if count == 0 { return Some(STATUS_INVALID_PARAMETER_3); }
    None
}

/// A range entry of no bytes names no memory to prefetch. # C: O(1)
pub const fn range_entry_refusal(bytes: u64) -> Option<u64> {
    if bytes == 0 { Some(STATUS_INVALID_PARAMETER_4) } else { None }
}

/// Where one range entry's byte count sits, from the array base. # C: O(1)
pub fn range_entry_bytes_address(addresses: u64, index: u64) -> Option<u64> {
    addresses.checked_add(index.checked_mul(MEMORY_RANGE_ENTRY_BYTES)?)?.checked_add(8)
}

pub const STATUS_CONFLICTING_ADDRESSES: u64 = 0xc000_0018;
pub const STATUS_UNABLE_TO_FREE_VM: u64 = 0xc000_001a;
pub const STATUS_FREE_VM_NOT_AT_BASE: u64 = 0xc000_009f;
pub const STATUS_MEMORY_NOT_ALLOCATED: u64 = 0xc000_00a0;

/// Commit of a range no allocation covers, and of a mapped file view.
pub const STATUS_NOT_MAPPED_VIEW: u64 = 0xc000_0019;
pub const STATUS_ALREADY_COMMITTED: u64 = 0xc000_0021;
pub const STATUS_NO_MEMORY: u64 = 0xc000_0017;
pub const STATUS_MAPPED_ALIGNMENT: u64 = 0xc000_0220;

/// The status a refused virtual-memory allocation or commit answers with.
/// # C: O(1)
pub const fn allocation_refusal_status(refusal: elf_load::nt_memory::NtStatus) -> u64 {
    use elf_load::nt_memory::NtStatus as S;
    match refusal {
        S::Success => STATUS_SUCCESS,
        S::InvalidParameter => STATUS_INVALID_PARAMETER,
        S::NoMemory => STATUS_NO_MEMORY,
        S::ConflictingAddresses => STATUS_CONFLICTING_ADDRESSES,
        S::NotMapped => STATUS_NOT_MAPPED_VIEW,
        S::AlreadyCommitted => STATUS_ALREADY_COMMITTED,
        S::NotCommitted => STATUS_NOT_COMMITTED,
        S::InvalidPageProtection => crate::nt_section_share::STATUS_INVALID_PAGE_PROTECTION,
    }
}

pub const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;

/// A protection change with no word to report the old protection through is
/// refused before anything else is read. # C: O(1)
pub const fn protect_old_protect_refusal(old_protect: u64) -> Option<u64> {
    if old_protect == 0 { Some(STATUS_ACCESS_VIOLATION) } else { None }
}

/// A protection change over pages that are reserved, not committed.
pub const STATUS_NOT_COMMITTED: u64 = 0xc000_002d;
pub const STATUS_PRIVILEGE_NOT_HELD: u64 = 0xc000_0061;

/// The status an allocation refused at admission answers with. # C: O(1)
pub const fn admission_refusal_status(refusal: elf_load::nt_memory::request::AllocRefusal) -> u64 {
    use elf_load::nt_memory::request::AllocRefusal as R;
    match refusal {
        R::InvalidParameter => STATUS_INVALID_PARAMETER,
        R::InvalidParameter3 => STATUS_INVALID_PARAMETER_3,
        R::PrivilegeNotHeld => STATUS_PRIVILEGE_NOT_HELD,
    }
}

/// The status a refused protection change answers with: a range outside one
/// region names no view the change can apply to. # C: O(1)
pub const fn protect_refusal_status(refusal: elf_load::nt_memory::NtStatus) -> u64 {
    use elf_load::nt_memory::NtStatus as S;
    match refusal {
        S::NotCommitted => STATUS_NOT_COMMITTED,
        S::InvalidPageProtection => crate::nt_section_share::STATUS_INVALID_PAGE_PROTECTION,
        _ => STATUS_INVALID_PARAMETER,
    }
}

/// The status a refused virtual-memory free answers with. # C: O(1)
pub const fn free_refusal_status(refusal: elf_load::nt_memory::FreeRefusal) -> u64 {
    use elf_load::nt_memory::FreeRefusal as R;
    match refusal {
        R::InvalidParameter => STATUS_INVALID_PARAMETER,
        R::InvalidParameter3 => STATUS_INVALID_PARAMETER_3,
        R::InvalidParameter4 => STATUS_INVALID_PARAMETER_4,
        R::MemoryNotAllocated => STATUS_MEMORY_NOT_ALLOCATED,
        R::FreeVmNotAtBase => STATUS_FREE_VM_NOT_AT_BASE,
        R::UnableToFreeVm => STATUS_UNABLE_TO_FREE_VM,
        R::ConflictingAddresses => STATUS_CONFLICTING_ADDRESSES,
    }
}

#[cfg(test)]
#[path = "tests/nt_memory_args.rs"]
mod tests;
