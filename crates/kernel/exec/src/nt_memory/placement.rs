//! Placement of a region under an address limit. The common VMM's advisory
//! search has no upper bound, so a region whose caller limits its highest
//! address is placed here: the hole is chosen from the mapped ranges, then
//! claimed with a no-replace fixed mapping, which refuses a hole another
//! thread filled in the meantime.
use hal::UserVirtAddr;
use vmm::AddressSpace;

use super::{allocate_with_write_watch, NtAllocation, NtStatus, ALLOCATION_GRANULARITY};
use super::request::LOWEST_USER_ADDRESS;

/// Holes filled by a concurrent mapping before the claim lands are searched
/// again this many times before the allocation reports no memory.
const PLACEMENT_RETRIES: usize = 8;

/// The start of a `len`-byte hole aligned to `align` inside `[lo, hi)` that
/// no mapping overlaps: the highest such start when `top_down`, else the
/// lowest. # C: O(log N + intersecting VMAs); # Lk: mmap read
pub fn free_slot(mm: &AddressSpace, len: u64, lo: u64, hi: u64, align: u64, top_down: bool) -> Option<u64> {
    let hi = hi.min(hal::USER_VA_END);
    if len == 0 || lo >= hi || hi - lo < len || !align.is_power_of_two() { return None; }
    let fit = |gap_start: u64, gap_end: u64| -> Option<u64> {
        let (start, end) = (gap_start.max(lo), gap_end.min(hi));
        if end <= start || end - start < len { return None; }
        let slot = if top_down { (end - len) & !(align - 1) } else { start.checked_add(align - 1)? & !(align - 1) };
        (slot >= start && slot.checked_add(len)? <= end).then_some(slot)
    };
    let mut cursor = lo;
    let mut best = None;
    mm.walk_vmas_in(lo, hi, |vma| {
        if let Some(slot) = fit(cursor, vma.start.as_u64()) {
            best = Some(slot);
            if !top_down { return false; }
        }
        cursor = cursor.max(vma.end.as_u64());
        cursor < hi
    });
    if top_down { fit(cursor, hi).or(best) } else { best.or_else(|| fit(cursor, hi)) }
}

/// Place a new private region of `size` bytes ending at or below `limit`
/// (inclusive highest address). # C: O(N_vmas) per attempt
pub fn allocate_below(as_: &AddressSpace, limit: u64, size: usize, protection: super::PageProtection, committed: bool,
    write_watch: bool, top_down: bool) -> Result<NtAllocation, NtStatus> {
    let hi = limit.saturating_add(1).min(hal::USER_VA_END);
    for _ in 0..PLACEMENT_RETRIES {
        let slot = free_slot(as_, size as u64, LOWEST_USER_ADDRESS, hi, ALLOCATION_GRANULARITY, top_down).ok_or(NtStatus::NoMemory)?;
        let base = UserVirtAddr::new(slot).ok_or(NtStatus::NoMemory)?;
        match allocate_with_write_watch(as_, Some(base), size, protection, committed, write_watch) {
            Err(NtStatus::ConflictingAddresses) => continue,
            other => return other,
        }
    }
    Err(NtStatus::NoMemory)
}

/// Place a region inside explicit address requirements. The search and claim
/// are retried together so a concurrent mapping cannot violate the bounds or
/// alignment after the hole was observed.
pub fn allocate_with_requirements(as_: &AddressSpace, lowest: u64, highest: u64, alignment: u64,
    size: usize, protection: super::PageProtection, committed: bool, write_watch: bool)
    -> Result<NtAllocation, NtStatus> {
    let lo = lowest.max(LOWEST_USER_ADDRESS);
    let hi = if highest == 0 {
        hal::USER_VA_END
    } else {
        highest.checked_add(1).unwrap_or(hal::USER_VA_END).min(hal::USER_VA_END)
    };
    for _ in 0..PLACEMENT_RETRIES {
        let slot = free_slot(as_, size as u64, lo, hi, alignment, false).ok_or(NtStatus::NoMemory)?;
        let base = UserVirtAddr::new(slot).ok_or(NtStatus::NoMemory)?;
        match allocate_with_write_watch(as_, Some(base), size, protection, committed, write_watch) {
            Err(NtStatus::ConflictingAddresses) => continue,
            other => return other,
        }
    }
    Err(NtStatus::NoMemory)
}
