//! The process API-set map: the namespace bytes of the catalog's schema
//! module, mapped read-only into the new process and named by
//! `PEB.ApiSetMap`. The bytes are the map; nothing here re-encodes them.

use hal::UserVirtAddr;
use pe::Error;
use vmm::{AddressSpace, MmapPlacement, VmaBacking, VmaFlags, VmaProt};

/// Page-rounded length of a mapped namespace.
/// # C: O(1)
pub(super) fn mapped_bytes(map: &pe::apiset::Namespace<'_>) -> Option<usize> {
    let page = hal::PAGE_SIZE_BYTES as usize;
    map.bytes().len().checked_add(page - 1).map(|end| end & !(page - 1))
}

/// Map the namespace read-only and return its user address; zero when the
/// process has no namespace, which a loader reads as "no contract present".
/// # C: O(namespace bytes)
pub(super) fn map(as_: &AddressSpace, map: Option<&pe::apiset::Namespace<'_>>) -> Result<u64, Error> {
    let Some(map) = map else { return Ok(0) };
    let bytes = mapped_bytes(map).ok_or(Error::Einval)?;
    let reservation = as_.mmap(None, bytes, VmaProt::READ, VmaFlags::PRIVATE, VmaBacking::Anonymous, false)
        .map_err(|_| Error::Einval)?;
    crate::nt_unmap::unmap_range(as_, reservation, bytes).map_err(|_| Error::Einval)?;
    let mut image = alloc::vec![0u8; bytes];
    image[..map.bytes().len()].copy_from_slice(map.bytes());
    let data = as_.stash_bytes(image.into_boxed_slice());
    as_.mmap_with_may_at(MmapPlacement::FixedNoReplace(reservation), bytes, VmaProt::READ, VmaProt::READ,
        VmaFlags::PRIVATE, VmaBacking::KernelBytes { data, off: 0 }).map_err(|_| Error::Einval)?;
    Ok(reservation.as_u64())
}

/// Undo `map` after a later step of process construction failed.
/// # C: O(1)
pub(super) fn unmap(as_: &AddressSpace, map: Option<&pe::apiset::Namespace<'_>>, address: u64) {
    let (Some(map), Some(base)) = (map, UserVirtAddr::new(address)) else { return };
    if let Some(bytes) = mapped_bytes(map) { let _ = crate::nt_unmap::unmap_range(as_, base, bytes); }
}

#[cfg(test)]
#[path = "tests/api_set.rs"]
mod tests;
