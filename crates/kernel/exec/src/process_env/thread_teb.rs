//! Thread-owned NT arenas: the TEB every new thread gets, its client ids,
//! fixed scratch fields and inline activation-context list, shared by the
//! initial thread's block and later threads' own mappings.
use hal::UserVirtAddr;
use pe::Error;
use alloc::vec;
use vmm::{AddressSpace, VmaProt};
use super::builder::{put_u16, put_u32, put_u64};
use super::layout::*;

/// Allocate the thread-local NT arena for a thread created after process
/// exec. The PEB remains process-owned; this arena is
/// thread-owned and carries the TEB self pointer, IDs, PEB pointer, and TLS.
/// # C: O(1)
pub fn build_thread_teb(process_id: u32, thread_id: u32, peb: u64, as_: &AddressSpace) -> Result<UserVirtAddr, Error> {
    build_thread_teb_with_stack(process_id, thread_id, peb, 0, 0, as_)
}

/// Allocate one thread-owned TEB and publish its NT_TIB stack bounds.
/// `stack_limit` is the low address and `stack_base` is the exclusive high
/// address. Zero bounds are accepted only for environment fixtures that have
/// no stack mapping; a live NT thread must supply both bounds.
/// # C: O(1)
pub fn build_thread_teb_with_stack(process_id: u32, thread_id: u32, peb: u64,
    stack_limit: u64, stack_base: u64, as_: &AddressSpace) -> Result<UserVirtAddr, Error> {
    build_thread_teb_with_stack_reservation(process_id, thread_id, peb, stack_limit, stack_base, stack_limit, as_)
}

/// Allocate a TEB whose committed stack limit and reservation base differ.
/// `deallocation_stack` is the low address of the complete reservation;
/// `stack_limit` is the low address of its initially committed high end.
pub fn build_thread_teb_with_stack_reservation(process_id: u32, thread_id: u32, peb: u64,
    stack_limit: u64, stack_base: u64, deallocation_stack: u64, as_: &AddressSpace) -> Result<UserVirtAddr, Error> {
    if (stack_limit == 0) != (stack_base == 0)
        || (stack_limit != 0 && stack_limit >= stack_base)
        || (deallocation_stack != 0 && deallocation_stack > stack_limit) { return Err(Error::Einval); }
    let reservation = super::reservation::reserve(as_, THREAD_TEB_BYTES, VmaProt::READ | VmaProt::WRITE)?;
    let base = reservation.as_u64();
    let mut teb = vec![0u8; THREAD_TEB_BYTES];
    put_u64(&mut teb, 0x30, base);
    put_u64(&mut teb, 0x60, peb);
    put_client_ids(&mut teb, 0, process_id, thread_id);
    put_u64(&mut teb, 0x58, base + THREAD_TLS_OFF as u64);
    put_u64(&mut teb, TEB_STACK_BASE_OFF, stack_base);
    put_u64(&mut teb, TEB_STACK_LIMIT_OFF, stack_limit);
    put_u64(&mut teb, TEB_DEALLOCATION_STACK_OFF, deallocation_stack);
    put_u64(&mut teb, TEB_ACTIVATION_CONTEXT_STACK_OFFSET,
        base + TEB_ACTIVATION_CONTEXT_STACK_INLINE as u64);
    init_activation_list(&mut teb, 0, base);
    init_thread_scratch(&mut teb, 0, base);
    // TEB.CurrentLocale stays zero: the first locale query fills it in.
    // TlsSlots and TlsExpansionSlots are deliberately zero-initialized.  A
    // later TlsAlloc/TlsSetValue call owns their contents and must not inherit
    // values from the process that created this thread.
    put_u64(&mut teb, TEB_SYSCALL_FRAME_OFFSET, base + THREAD_SYSCALL_FRAME_OFF as u64);
    super::reservation::fill(as_, reservation, VmaProt::READ | VmaProt::WRITE, teb)?;
    Ok(reservation)
}

/// Remove exactly one TEB mapping produced by this module.
/// # C: O(1)
pub fn unmap_thread_teb(teb: UserVirtAddr, as_: &AddressSpace) -> bool {
    let Some(vma) = as_.find_vma(teb) else { return false; };
    if vma.start != teb || vma.end.as_u64().checked_sub(teb.as_u64()) != Some(THREAD_TEB_BYTES as u64) {
        return false;
    }
    crate::nt_unmap::unmap_range(as_, teb, THREAD_TEB_BYTES).is_ok()
}

/// Publish the thread-owned scratch fields a freshly created NT thread is
/// entitled to find already filled in: the fixed fiber-data marker and the
/// scratch string descriptor addressing its own inline buffer.
/// # C: O(1)
pub(super) fn init_thread_scratch(block: &mut [u8], teb_off: usize, teb_address: u64) {
    put_u64(block, teb_off + TEB_FIBER_DATA_OFF, TEB_FIBER_DATA);
    put_u16(block, teb_off + TEB_STATIC_UNICODE_STRING_OFF, 0);
    put_u16(block, teb_off + TEB_STATIC_UNICODE_STRING_OFF + 2, TEB_STATIC_UNICODE_BUFFER_BYTES as u16);
    put_u64(block, teb_off + TEB_STATIC_UNICODE_STRING_OFF + 8,
        teb_address + TEB_STATIC_UNICODE_BUFFER_OFF as u64);
}

/// A new thread's `ClientId` and its `RealClientId` name the same process
/// and thread. # C: O(1)
pub(super) fn put_client_ids(block: &mut [u8], teb_off: usize, process_id: u32, thread_id: u32) {
    for at in [TEB_CLIENT_ID_OFF, TEB_REAL_CLIENT_ID_OFF] {
        put_u32(block, teb_off + at, process_id);
        put_u32(block, teb_off + at + POINTER_BYTES, thread_id);
    }
}

pub(super) fn init_activation_list(block: &mut [u8], teb_off: usize, teb_address: u64) {
    let offset = TEB_ACTIVATION_CONTEXT_STACK_INLINE + ACTIVATION_LIST_OFF;
    let address = teb_address + offset as u64;
    put_u64(block, teb_off + offset, address);
    put_u64(block, teb_off + offset + POINTER_BYTES, address);
}


#[cfg(test)]
#[path = "tests/sibling_mmap.rs"]
mod sibling_mmap;
