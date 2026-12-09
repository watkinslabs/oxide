//! Kernel-built content at an address the hole search chose. Content that
//! names its own base (TEB self pointer, PEB strings) is built after an
//! anonymous reservation fixes its range, then replaces that reservation in
//! place: the range is never free between the two, so a sibling thread's
//! mapping cannot land in it.
use alloc::vec::Vec;
use hal::UserVirtAddr;
use pe::Error;
use vmm::{AddressSpace, MmapPlacement, VmaBacking, VmaFlags, VmaProt};

/// Reserve `len` bytes for content built against its own address.
/// # C: O(N_vmas)
pub(super) fn reserve(as_: &AddressSpace, len: usize, prot: VmaProt) -> Result<UserVirtAddr, Error> {
    as_.mmap(None, len, prot, VmaFlags::PRIVATE, VmaBacking::Anonymous, false).map_err(|_| Error::Einval)
}

/// Replace the caller's own `reservation` with `block`. The fixed placement
/// removes the reservation and inserts the content under one VMA write lock.
/// On refusal the reservation is released.
/// # C: O(log N_vmas)
pub(super) fn fill(as_: &AddressSpace, reservation: UserVirtAddr, prot: VmaProt, block: Vec<u8>) -> Result<(), Error> {
    let len = block.len();
    let data = as_.stash_bytes(block.into_boxed_slice());
    if as_.mmap_with_may_at(MmapPlacement::Fixed(reservation), len, prot, prot,
        VmaFlags::PRIVATE, VmaBacking::KernelBytes { data, off: 0 }).is_err() {
        let _ = crate::nt_unmap::unmap_range(as_, reservation, len);
        return Err(Error::Einval);
    }
    Ok(())
}
