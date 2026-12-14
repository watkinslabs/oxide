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
/// none of the sorted, disjoint `mapped` ranges overlaps: the highest such
/// start when `top_down`, else the lowest. # C: O(N_ranges)
pub fn free_slot(mapped: &[(u64, u64)], len: u64, lo: u64, hi: u64, align: u64, top_down: bool) -> Option<u64> {
    if len == 0 || lo >= hi || hi - lo < len { return None; }
    let fit = |gap_start: u64, gap_end: u64| -> Option<u64> {
        let (start, end) = (gap_start.max(lo), gap_end.min(hi));
        if end <= start || end - start < len { return None; }
        let slot = if top_down { (end - len) & !(align - 1) } else { start.checked_add(align - 1)? & !(align - 1) };
        (slot >= start && slot.checked_add(len)? <= end).then_some(slot)
    };
    let mut gaps = alloc::vec::Vec::new();
    let mut cursor = 0u64;
    for &(start, end) in mapped {
        if start > cursor { gaps.push((cursor, start)); }
        cursor = cursor.max(end);
    }
    gaps.push((cursor, u64::MAX));
    if top_down { gaps.iter().rev().find_map(|&(s, e)| fit(s, e)) } else { gaps.iter().find_map(|&(s, e)| fit(s, e)) }
}

/// Place a new private region of `size` bytes ending at or below `limit`
/// (inclusive highest address). # C: O(N_vmas) per attempt
pub fn allocate_below(as_: &AddressSpace, limit: u64, size: usize, protection: super::PageProtection, committed: bool,
    write_watch: bool, top_down: bool) -> Result<NtAllocation, NtStatus> {
    let hi = limit.saturating_add(1).min(hal::USER_VA_END);
    for _ in 0..PLACEMENT_RETRIES {
        let mapped: alloc::vec::Vec<(u64, u64)> = as_.snapshot_vmas().iter().map(|v| (v.start.as_u64(), v.end.as_u64())).collect();
        let slot = free_slot(&mapped, size as u64, LOWEST_USER_ADDRESS, hi, ALLOCATION_GRANULARITY, top_down).ok_or(NtStatus::NoMemory)?;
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
        let mapped: alloc::vec::Vec<(u64, u64)> = as_.snapshot_vmas().iter().map(|v| (v.start.as_u64(), v.end.as_u64())).collect();
        let slot = free_slot(&mapped, size as u64, lo, hi, alignment, false).ok_or(NtStatus::NoMemory)?;
        let base = UserVirtAddr::new(slot).ok_or(NtStatus::NoMemory)?;
        match allocate_with_write_watch(as_, Some(base), size, protection, committed, write_watch) {
            Err(NtStatus::ConflictingAddresses) => continue,
            other => return other,
        }
    }
    Err(NtStatus::NoMemory)
}
