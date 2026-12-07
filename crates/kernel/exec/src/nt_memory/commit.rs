//! Committing pages of an existing NT allocation. The range names one
//! allocation (the reference's view): it must lie wholly inside it, and every
//! page in it is committed with the requested protection, whether it was
//! reserved or already committed, however the allocation's pages are split
//! by earlier commits and protection changes. A gap, or a range reaching past
//! the allocation, names no view; a mapped section or image view is already
//! committed unless its pages are reserved.
use alloc::vec::Vec;
use hal::UserVirtAddr;
use vmm::{AddressSpace, VmaFlags};
use super::{NtStatus, PageProtection};

/// One VMA's facts the commit decision reads.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Segment { pub start: u64, pub end: u64, pub reserved: bool, pub origin: Option<u64>, pub view: bool, pub free_placeholder: bool }

/// One change the commit makes: reserved pages committed, or committed pages
/// given the requested protection.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Step { Commit { start: u64, end: u64 }, Protect { start: u64, end: u64 } }

/// The changes committing `[start, end)` makes over the VMAs `segments`, in
/// address order from the one containing `start`. # C: O(N_segments)
pub fn plan(start: u64, end: u64, segments: &[Segment]) -> Result<Vec<Step>, NtStatus> {
    let first = segments.first().filter(|segment| segment.start <= start && start < segment.end).ok_or(NtStatus::NotMapped)?;
    let origin = first.origin.ok_or(NtStatus::NotMapped)?;
    let mut steps = Vec::new();
    let mut cursor = start;
    for segment in segments {
        if cursor >= end { break; }
        // The allocation's pages are contiguous and all carry its origin.
        if segment.start != cursor && !(segment.start <= cursor && cursor < segment.end) { return Err(NtStatus::NotMapped); }
        if segment.origin != Some(origin) { return Err(NtStatus::NotMapped); }
        if segment.view && !segment.reserved { return Err(NtStatus::AlreadyCommitted); }
        if segment.free_placeholder { return Err(NtStatus::ConflictingAddresses); }
        let step_end = segment.end.min(end);
        steps.try_reserve(1).map_err(|_| NtStatus::NoMemory)?;
        steps.push(if segment.reserved { Step::Commit { start: cursor, end: step_end } } else { Step::Protect { start: cursor, end: step_end } });
        cursor = step_end;
    }
    if cursor < end { return Err(NtStatus::NotMapped); }
    Ok(steps)
}

/// The VMAs covering `[start, end)` from the one containing `start`, as
/// segments; stops at the first gap. # C: O(K log N_vmas)
fn segments(as_: &AddressSpace, start: u64, end: u64) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut cursor = start;
    while cursor < end {
        let Some(address) = UserVirtAddr::new(cursor) else { break };
        let Some(vma) = as_.find_vma(address) else { break };
        if out.try_reserve(1).is_err() { break; }
        out.push(Segment { start: vma.start.as_u64(), end: vma.end.as_u64(), reserved: vma.flags.contains(VmaFlags::NT_RESERVED),
            origin: vma.mapping_origin.map(|origin| origin.as_u64()),
            view: vma.flags.intersects(VmaFlags::NT_SECTION_VIEW | VmaFlags::NT_IMAGE_VIEW),
            free_placeholder: vma.flags.contains(VmaFlags::NT_FREE_PLACEHOLDER) });
        cursor = vma.end.as_u64();
    }
    out
}

/// Commit `size` bytes at `base` inside one allocation with `protection`.
/// # C: O(K log N_vmas + pages)
pub fn commit(as_: &AddressSpace, base: UserVirtAddr, size: usize, protection: PageProtection) -> Result<(), NtStatus> {
    let start = base.as_u64();
    let end = start.checked_add(size as u64).ok_or(NtStatus::InvalidParameter)?;
    let steps = plan(start, end, &segments(as_, start, end))?;
    let first = as_.find_vma(base).ok_or(NtStatus::NotMapped)?;
    let protection = super::allocate::admit_protection(&first, protection)?;
    for step in steps {
        let (first, last, reserved) = match step { Step::Commit { start, end } => (start, end, true), Step::Protect { start, end } => (start, end, false) };
        let address = UserVirtAddr::new(first).ok_or(NtStatus::InvalidParameter)?;
        let length = (last - first) as usize;
        let result = if reserved { as_.commit_reserved(address, length, protection.prot, protection.word) }
            else { as_.mprotect_region(address, length, protection.prot, protection.word).map(|_| ()) };
        result.map_err(|error| match error { vmm::Error::Fault => NtStatus::NotMapped, _ => NtStatus::InvalidParameter })?;
    }
    Ok(())
}

