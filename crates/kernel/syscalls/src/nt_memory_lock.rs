//! Native Windows virtual-memory locking over the one mlock owner.

#![cfg(target_os = "oxide-kernel")]

use syscall::UserPtr;
use vmm::{AddressSpace, VmaFlags};

const PAGE: u64 = hal::PAGE_SIZE_BYTES;
const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;

/// `NtLockVirtualMemory` on the address space the process handle names (own or
/// remote): round the user range, publish the rounded range, then the one
/// mlock owner (`pmm::user_as::mlock_fixup` + `mm_populate`) sets `VM_LOCKED`,
/// pins present frames through that mm's own tables and populates the rest.
/// # C: O(len/PAGE)
pub fn dispatch(mm: &AddressSpace, address: UserPtr<u64>, size: UserPtr<u64>) -> u64 {
    let raw_address = match uaccess::get_user_u64(address.as_u64()) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
    let raw_size = match uaccess::get_user_u64(size.as_u64()) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
    let start = raw_address & !(PAGE - 1);
    let Some(end) = raw_address.checked_add(raw_size).and_then(|value| value.checked_add(PAGE - 1))
        .map(|value| value & !(PAGE - 1)) else { return STATUS_INVALID_PARAMETER };
    let Some(length) = end.checked_sub(start) else { return STATUS_INVALID_PARAMETER };
    if uaccess::put_user_u64(address.as_u64(), start).is_err()
        || uaccess::put_user_u64(size.as_u64(), length).is_err() { return STATUS_INVALID_PARAMETER; }
    let Some(start) = hal::UserVirtAddr::new(start) else { return STATUS_ACCESS_DENIED };
    let Ok(length) = usize::try_from(length) else { return STATUS_ACCESS_DENIED };
    let outcome = pmm::user_as::mlock_fixup(mm, start, length, VmaFlags::LOCKED);
    if outcome.error.is_some() { return STATUS_ACCESS_DENIED; }
    if pmm::user_as::mm_populate(mm, &outcome.spans).is_err() { return STATUS_ACCESS_DENIED; }
    STATUS_SUCCESS
}

/// `NtUnlockVirtualMemory` over the same owner, for any process handle.
/// Unlocking never requires the memlock admission check; it only releases
/// state previously owned by the range. # C: O(len/PAGE)
pub fn unlock(mm: &AddressSpace, address: UserPtr<u64>, size: UserPtr<u64>) -> u64 {
    let raw_address = match uaccess::get_user_u64(address.as_u64()) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
    let raw_size = match uaccess::get_user_u64(size.as_u64()) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
    let start = raw_address & !(PAGE - 1);
    let Some(end) = raw_address.checked_add(raw_size).and_then(|value| value.checked_add(PAGE - 1))
        .map(|value| value & !(PAGE - 1)) else { return STATUS_INVALID_PARAMETER };
    let Some(length) = end.checked_sub(start) else { return STATUS_INVALID_PARAMETER };
    if uaccess::put_user_u64(address.as_u64(), start).is_err()
        || uaccess::put_user_u64(size.as_u64(), length).is_err() { return STATUS_INVALID_PARAMETER; }
    let Some(start) = hal::UserVirtAddr::new(start) else { return STATUS_ACCESS_DENIED };
    let Ok(length) = usize::try_from(length) else { return STATUS_ACCESS_DENIED };
    let outcome = pmm::user_as::mlock_fixup(mm, start, length, VmaFlags::empty());
    if outcome.error.is_some() { return STATUS_ACCESS_DENIED; }
    STATUS_SUCCESS
}
