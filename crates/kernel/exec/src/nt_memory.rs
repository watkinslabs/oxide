use hal::UserVirtAddr;
use vmm::{AddressSpace, MmapPlacement, VmaBacking, VmaFlags, VmaProt};

mod release;
mod commit;
mod allocate;
mod placement;
pub mod placeholder;
pub mod protection;
pub mod request;
pub use protection::PageProtection;
pub use allocate::{allocate_virtual, protect_virtual, reset};
pub use placement::{allocate_below, free_slot};
pub use release::{free_virtual, FreeRefusal, MEM_COALESCE_PLACEHOLDERS, MEM_DECOMMIT, MEM_PRESERVE_PLACEHOLDER, MEM_RELEASE};

const PAGE: usize = hal::PAGE_SIZE_BYTES as usize;
/// The system allocation granularity. Every native allocation and view the
/// kernel places itself starts on it, and a reserving request rounds a
/// supplied base down to it. It is coarser than the page size the Linux VMM
/// places on, and that difference is load-bearing: native code recovers a
/// region's base by rounding an interior address down to this granule, so a
/// finer placement makes the recovered base name memory outside the region.
pub const ALLOCATION_GRANULARITY: u64 = 0x1_0000;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NtStatus { Success, InvalidParameter, NoMemory, ConflictingAddresses, NotMapped, AlreadyCommitted, NotCommitted, InvalidPageProtection }

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtAllocation { pub base: UserVirtAddr, pub size: usize, pub protection: VmaProt, pub reserved: bool }

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtMemoryInfo { pub base: UserVirtAddr, pub allocation_base: UserVirtAddr, pub size: usize, pub protection: VmaProt, pub may_protection: VmaProt, pub committed: bool, pub mapped_view: bool, pub image_view: bool,
    /// The page and allocation protection words the record reports.
    pub protect_word: u32, pub allocation_word: u32 }

/// Encoded byte length of the basic memory-information record on 64-bit.
pub const BASIC_MEMORY_INFORMATION_BYTES: usize = 48;
/// Encoded 64-bit `MEMORY_REGION_INFORMATION` size.
pub const REGION_INFORMATION_BYTES: usize = 48;

// Region state and region kind, as the encoded record reports them.
use request::{MEM_COMMIT, MEM_RESERVE};
const MEM_FREE: u32 = 0x0001_0000;
const MEM_PRIVATE: u32 = 0x0002_0000;
const MEM_MAPPED: u32 = 0x0004_0000;
const MEM_IMAGE: u32 = 0x0100_0000;

/// The Windows page-protection word one address-space protection encodes to.
/// # C: O(1)
pub fn windows_protection_word(protection: VmaProt) -> u32 {
    match (protection.contains(VmaProt::READ), protection.contains(VmaProt::WRITE), protection.contains(VmaProt::EXEC)) {
        (false, false, false) => 0x01,
        (true, false, false) => 0x02,
        (true, true, false) => 0x04,
        (false, false, true) => 0x10,
        (true, false, true) => 0x20,
        (true, true, true) => 0x40,
        _ => 0x01,
    }
}

/// Encode the record a basic memory query copies out.
///
/// The allocation protection is the widest protection the region was placed
/// with, not the protection it currently carries: reprotecting one page of a
/// mapped image must not rewrite the region's own allocation protection. A
/// region that is reserved and not committed reports no page protection at
/// all, and the word after the allocation protection is padding the record
/// leaves zero. # C: O(1)
pub fn encode_basic_information(info: &NtMemoryInfo) -> [u8; BASIC_MEMORY_INFORMATION_BYTES] {
    let mut out = [0u8; BASIC_MEMORY_INFORMATION_BYTES];
    let free = info.allocation_base.as_u64() == 0;
    out[0..8].copy_from_slice(&info.base.as_u64().to_le_bytes());
    out[8..16].copy_from_slice(&info.allocation_base.as_u64().to_le_bytes());
    if !free { out[16..20].copy_from_slice(&info.allocation_word.to_le_bytes()); }
    out[24..32].copy_from_slice(&(info.size as u64).to_le_bytes());
    let state = if free { MEM_FREE } else if info.committed { MEM_COMMIT } else { MEM_RESERVE };
    out[32..36].copy_from_slice(&state.to_le_bytes());
    if !free && info.committed { out[36..40].copy_from_slice(&info.protect_word.to_le_bytes()); }
    let kind = if free { 0 } else if info.image_view { MEM_IMAGE } else if info.mapped_view { MEM_MAPPED } else { MEM_PRIVATE };
    out[40..44].copy_from_slice(&kind.to_le_bytes());
    out
}

/// Encode the native region record. The VMM's `NtMemoryInfo` already describes
/// one allocation region after placeholder/VMA splitting, so its extent is
/// the region extent and its committed bit supplies `CommitSize`.
/// # C: O(1)
pub fn encode_region_information(info: &NtMemoryInfo) -> [u8; REGION_INFORMATION_BYTES] {
    let mut out = [0u8; REGION_INFORMATION_BYTES];
    out[0..8].copy_from_slice(&info.allocation_base.as_u64().to_le_bytes());
    out[8..12].copy_from_slice(&info.allocation_word.to_le_bytes());
    let region_type = if info.image_view { 0x04u32 } else if info.mapped_view { 0x02u32 } else { 0 };
    out[12..16].copy_from_slice(&region_type.to_le_bytes());
    out[16..24].copy_from_slice(&(info.size as u64).to_le_bytes());
    let commit = if info.committed { info.size as u64 } else { 0 };
    out[24..32].copy_from_slice(&commit.to_le_bytes());
    out
}

/// Result of one native NT process-memory transfer. The destination is
/// validated by the syscall boundary before this owner is called; a failed
/// source or destination copy contributes no bytes for its current chunk.
#[cfg(target_os = "oxide-kernel")]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtCopyResult { pub copied: usize }

/// Copy between buffers in the current process address space. This is the
/// transfer owner for both read and write; remote address spaces must acquire
/// their own address-space-aware operation before reaching here.
/// # C: O(size / PAGE)
#[cfg(target_os = "oxide-kernel")]
pub fn copy_current_process(read: bool, source: u64, destination: u64, size: usize) -> NtCopyResult {
    let mut copied = 0usize;
    let mut scratch = [0u8; PAGE];
    while copied < size {
        let count = (size - copied).min(PAGE);
        let Some(src) = source.checked_add(copied as u64) else { break };
        let Some(dst) = destination.checked_add(copied as u64) else { break };
        let result = if read {
            if uaccess::copy_from_user(&mut scratch[..count], src).is_err() { break; }
            uaccess::copy_to_user(dst, &scratch[..count])
        } else {
            if uaccess::copy_from_user(&mut scratch[..count], dst).is_err() { break; }
            uaccess::copy_to_user(src, &scratch[..count])
        };
        if result.is_err() { break; }
        copied += count;
    }
    NtCopyResult { copied }
}

/// Normalize an NT protection request to the page range it covers.
/// # C: O(1)
pub fn normalize_protection_range(base: u64, size: u64) -> Result<(UserVirtAddr, usize), NtStatus> {
    if size == 0 { return Err(NtStatus::InvalidParameter); }
    let page = PAGE as u64;
    let start = base & !(page - 1);
    let end = base.checked_add(size).ok_or(NtStatus::InvalidParameter)?;
    let rounded_end = end.checked_add(page - 1).ok_or(NtStatus::InvalidParameter)? & !(page - 1);
    if rounded_end <= start || rounded_end - start > usize::MAX as u64 {
        return Err(NtStatus::InvalidParameter);
    }
    let start = UserVirtAddr::new(start).ok_or(NtStatus::InvalidParameter)?;
    Ok((start, (rounded_end - start.as_u64()) as usize))
}

/// Normalize an NT allocation request to its page-covered range.
/// # C: O(1)
pub fn normalize_allocation_range(base: Option<u64>, size: u64, reserving: bool)
    -> Result<(Option<UserVirtAddr>, usize), NtStatus> {
    if size == 0 { return Err(NtStatus::InvalidParameter); }
    let page = PAGE as u64;
    // A request that reserves address space rounds its base down to the
    // allocation granularity; one that only commits inside an existing
    // reservation rounds to a page. The end always rounds up to a page, so a
    // base that moves down lengthens the range rather than shortening it.
    let floor = if reserving { ALLOCATION_GRANULARITY } else { page };
    let start = match base {
        Some(raw) => raw & !(floor - 1),
        None => 0,
    };
    let end = match base {
        Some(raw) => raw.checked_add(size),
        None => Some(size),
    }.ok_or(NtStatus::InvalidParameter)?;
    let rounded_end = end.checked_add(page - 1).ok_or(NtStatus::InvalidParameter)? & !(page - 1);
    if rounded_end <= start || rounded_end - start > usize::MAX as u64 {
        return Err(NtStatus::InvalidParameter);
    }
    let start = if base.is_some() {
        Some(UserVirtAddr::new(start).ok_or(NtStatus::InvalidParameter)?)
    } else { None };
    Ok((start, (rounded_end - start.map_or(0, |v| v.as_u64())) as usize))
}

/// The leaf rights one Windows page-protection word installs
/// (`protection` table); modifier bits are refused. # C: O(1)
pub fn windows_protection(raw: u32) -> Result<VmaProt, NtStatus> {
    PageProtection::from_word(raw).map(|p| p.prot).map_err(|_| NtStatus::InvalidParameter)
}

/// Check that a section view does not request access absent from creation
/// protection. # C: O(1)
pub fn section_view_protection(maximum: VmaProt, requested: VmaProt) -> Result<VmaProt, NtStatus> {
    if requested.difference(maximum).is_empty() { Ok(requested) }
    else { Err(NtStatus::InvalidParameter) }
}

/// Admit the alignment required by the NT section-view ABI. The Linux mmap
/// owner still receives a page-aligned offset after this boundary check.
/// # C: O(1)
pub fn section_offset_admitted(offset: u64) -> bool {
    offset & (ALLOCATION_GRANULARITY - 1) == 0
}

/// Allocate private anonymous NT memory through the common VMM.
/// # C: O(log N_vmas)
pub fn allocate(as_: &AddressSpace, base: Option<UserVirtAddr>, size: usize, protection: VmaProt, committed: bool) -> Result<NtAllocation, NtStatus> {
    allocate_with_write_watch(as_, base, size, PageProtection::from_prot(protection), committed, false)
}

/// Allocate private anonymous NT memory with optional VMM-owned dirty tracking.
/// # C: O(number of pages) when write-watch is enabled
pub fn allocate_with_write_watch(as_: &AddressSpace, base: Option<UserVirtAddr>, size: usize, protection: PageProtection, committed: bool, write_watch: bool) -> Result<NtAllocation, NtStatus> {
    let placement = match base {
        Some(base) => MmapPlacement::FixedNoReplace(base),
        // A base the kernel chooses is chosen on the allocation granularity.
        None => MmapPlacement::AdvisoryAligned { hint: None, align: ALLOCATION_GRANULARITY },
    };
    allocate_region(as_, placement, size, protection, committed, if write_watch { VmaFlags::NT_WRITE_WATCH } else { VmaFlags::empty() })
}

/// Place one private allocation. Its allocation protection is recorded as a
/// word beside the leaf rights; the mapping rights stay read-write-execute,
/// as for any private anonymous mapping, so a later commit or protection
/// change is admitted by the word rules, never narrowed by the first one.
/// # C: O(number of pages) when write-watch is enabled
pub(crate) fn allocate_region(as_: &AddressSpace, placement: MmapPlacement, size: usize, protection: PageProtection,
    committed: bool, extra: VmaFlags) -> Result<NtAllocation, NtStatus> {
    if size == 0 || size % PAGE != 0 { return Err(NtStatus::InvalidParameter); }
    if protection.write_copy() { return Err(NtStatus::InvalidPageProtection); }
    let flags = (if committed { VmaFlags::PRIVATE } else { VmaFlags::PRIVATE | VmaFlags::NT_RESERVED }) | extra;
    let actual = if committed { protection.prot } else { VmaProt::empty() };
    let base = as_.mmap_nt_region(placement, size, actual, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC, flags,
        VmaBacking::Anonymous, protection.recorded())
        .map_err(|error| match error {
            vmm::MmapError::Exists => NtStatus::ConflictingAddresses,
            vmm::MmapError::Vmm(_) => NtStatus::NoMemory,
        })?;
    let write_watch = extra.contains(VmaFlags::NT_WRITE_WATCH);
    if write_watch && as_.register_write_watch(base.as_u64(), size).is_err() {
        let _ = crate::nt_unmap::unmap_range(as_, base, size); return Err(NtStatus::InvalidParameter);
    }
    Ok(NtAllocation { base, size, protection: actual, reserved: !committed })
}

/// Allocate a new committed region for a null base, or commit a range inside
/// an existing NT reservation for a supplied base. The distinction belongs to
/// the VM owner because both paths mutate one VMA transaction.
/// # C: O(log N_vmas)
pub fn allocate_or_commit(as_: &AddressSpace, base: Option<UserVirtAddr>, size: usize,
    protection: VmaProt) -> Result<NtAllocation, NtStatus> {
    let Some(base) = base else { return allocate(as_, None, size, protection, true); };
    commit::commit(as_, base, size, PageProtection::from_prot(protection))?;
    Ok(NtAllocation { base, size, protection, reserved: false })
}

/// Release one NT allocation extent. Compatible adjacent VMAs can be merged
/// by the common VMM, so use the recorded extent rather than the VMA size.
/// # C: O(log N_vmas)
pub fn free(as_: &AddressSpace, allocation: NtAllocation) -> NtStatus {
    if allocation.size == 0 || allocation.size % PAGE != 0 { return NtStatus::InvalidParameter; }
    let Some(vma) = as_.find_vma(allocation.base) else { return NtStatus::NotMapped };
    if allocation.reserved != vma.flags.contains(VmaFlags::NT_RESERVED) { return NtStatus::InvalidParameter; }
    let Some(end) = allocation.base.as_u64().checked_add(allocation.size as u64) else { return NtStatus::InvalidParameter; };
    if allocation.base.as_u64() < vma.start.as_u64() || end > vma.end.as_u64() { return NtStatus::InvalidParameter; }
    let watched = vma.flags.contains(VmaFlags::NT_WRITE_WATCH);
    if crate::nt_unmap::unmap_range(as_, allocation.base, allocation.size).is_ok() {
        if watched { as_.unregister_write_watch(allocation.base.as_u64(), allocation.size); }
        NtStatus::Success
    } else { NtStatus::NotMapped }
}

/// Change protection and return the previous protection.
/// # C: O(log N_vmas)
pub fn protect(as_: &AddressSpace, base: UserVirtAddr, size: usize, protection: VmaProt)
    -> Result<VmaProt, NtStatus> {
    as_.mprotect_region(base, size, protection, PageProtection::from_prot(protection).word).map(|(old, _)| old)
        .map_err(|error| match error { vmm::Error::Fault => NtStatus::NotMapped, _ => NtStatus::InvalidParameter })
}

/// Query the VMA containing an address.
/// # C: O(log N_vmas)
pub fn query(as_: &AddressSpace, address: UserVirtAddr) -> Result<NtMemoryInfo, NtStatus> {
    let base = UserVirtAddr::new(address.as_u64() & !(PAGE as u64 - 1)).ok_or(NtStatus::InvalidParameter)?;
    let vma = as_.find_vma(base).ok_or(NtStatus::NotMapped)?;
    let image = vma.flags.contains(VmaFlags::NT_IMAGE_VIEW);
    Ok(NtMemoryInfo { base, allocation_base: vma.mapping_origin.unwrap_or(vma.start), size: (vma.end.as_u64() - base.as_u64()) as usize, protection: vma.prot, may_protection: vma.may_prot, committed: !vma.flags.contains(VmaFlags::NT_RESERVED), mapped_view: vma.flags.contains(VmaFlags::NT_SECTION_VIEW), image_view: image,
        protect_word: protection::page_word(vma.nt_protect, vma.prot, image),
        allocation_word: protection::allocation_word(vma.nt_protect, vma.may_prot, image) })
}

/// Describe the free region beginning at an unmapped address.
/// # C: O(log N_vmas)
pub fn query_free(as_: &AddressSpace, address: UserVirtAddr) -> Result<NtMemoryInfo, NtStatus> {
    let base = UserVirtAddr::new(address.as_u64() & !(PAGE as u64 - 1)).ok_or(NtStatus::InvalidParameter)?;
    let mut end = hal::USER_VA_END;
    as_.walk_vmas_in(base.as_u64(), end, |vma| {
        if vma.start <= base { return true; }
        end = vma.start.as_u64();
        false
    });
    if end <= base.as_u64() { return Err(NtStatus::InvalidParameter); }
    Ok(NtMemoryInfo { base, allocation_base: UserVirtAddr::new(0).unwrap(), size: (end - base.as_u64()) as usize, protection: VmaProt::empty(), may_protection: VmaProt::empty(), committed: false, mapped_view: false, image_view: false, protect_word: 0, allocation_word: 0 })
}

#[cfg(test)]
mod tests;
