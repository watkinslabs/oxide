//! Native process virtual-memory copy for the Windows personality.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};

use crate::nt_process_memory_policy::{completion_status, copy_operands, destination_fault_status, write_destination_fault_status, write_source_fault_status};

const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_VM_WRITE: u32 = 0x0020;

/// Copy memory between the caller and the process a handle names: the
/// caller's own address space through the user-access fault boundary, another
/// process's through the foreign page walker.
/// # C: O(size / page)
pub fn dispatch(call: NtCall) -> Option<u64> {
    let read = match call.service {
        NtService::NtReadVirtualMemory => true,
        NtService::NtWriteVirtualMemory => false,
        _ => return None,
    };
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    // A read needs the VM-read right, a write the VM-write right, on a handle
    // that names a process; the address space is selected like every other
    // memory service's (`nt_process_handles::process_memory`).
    let desired_access = if read { PROCESS_VM_READ } else { PROCESS_VM_WRITE };
    let size = match usize::try_from(call.args.a3) { Ok(size) => size, Err(_) => return Some(STATUS_INVALID_PARAMETER) };
    let space = match crate::nt_process_handles::process_memory(call.args.a0, cur, desired_access) { Ok(space) => space, Err(status) => return Some(status) };
    let same_process = space.remote.is_none();
    let (source, destination) = copy_operands(read, call.args.a1, call.args.a2);
    let copied = if same_process {
        if read {
            let destination_valid = if size == 0 { true } else { crate::userbuf::validate_user_buf_writable(destination, call.args.a3, 1).is_ok() };
            if let Some(status) = destination_fault_status(size, destination_valid) { return Some(status); }
        } else {
            let source_valid = if size == 0 { true } else { crate::userbuf::validate_user_buf_readable(source, call.args.a3, 1).is_ok() };
            if let Some(status) = write_source_fault_status(size, source_valid) { return Some(status); }
            let destination_valid = if size == 0 { true } else { crate::userbuf::validate_user_buf_writable(destination, call.args.a3, 1).is_ok() };
            if let Some(status) = write_destination_fault_status(size, destination_valid) { return Some(status); }
        }
        elf_load::nt_memory::copy_current_process(read, source, destination, size).copied
    } else {
        let mm = space.mm;
        if read {
            let destination_valid = if size == 0 { true } else { crate::userbuf::validate_user_buf_writable(destination, call.args.a3, 1).is_ok() };
            if let Some(status) = destination_fault_status(size, destination_valid) { return Some(status); }
        } else {
            let source_valid = if size == 0 { true } else { crate::userbuf::validate_user_buf_readable(source, call.args.a3, 1).is_ok() };
            if let Some(status) = write_source_fault_status(size, source_valid) { return Some(status); }
        }
        copy_remote_process(read, &mm, source, destination, size)
    };
    if call.args.a4 != 0 && uaccess::put_user_u64(call.args.a4, copied as u64).is_err() {
        return Some(STATUS_ACCESS_VIOLATION);
    }
    Some(completion_status(size, copied))
}

/// Write `bytes` at `va` in another process's address space, page by page,
/// stopping at the first page the target does not map writable. Returns the
/// bytes written. # C: O(len / page)
pub(crate) fn write_remote(target: &vmm::AddressSpace, va: u64, bytes: &[u8]) -> usize {
    const PAGE: u64 = hal::PAGE_SIZE_BYTES as u64;
    let mut written = 0;
    while written < bytes.len() {
        let Some(dst) = va.checked_add(written as u64) else { break; };
        let count = (bytes.len() - written).min((PAGE - (dst & (PAGE - 1))) as usize);
        let Some(page) = hal::UserVirtAddr::new(dst & !(PAGE - 1)) else { break; };
        let Some(vma) = target.find_vma(page) else { break; };
        if !vma.prot.contains(vmm::VmaProt::WRITE) { break; }
        if pmm::user_as::prefault_user_range_with_access(target, dst & !(PAGE - 1), count as u64, vmm::FaultAccess::Write).is_err() { break; }
        // SAFETY: the target range was just faulted writable; the source is
        // a kernel buffer distinct from the target's user pages.
        let n = unsafe { pmm::user_as::write_foreign_user(target, dst, &bytes[written..written + count], false) };
        written += n;
        if n != count { break; }
    }
    written
}

/// Read `out.len()` bytes at `va` of another process's address space, page
/// by page, stopping at the first page it does not map readable. Returns the
/// bytes read. # C: O(len / page)
pub(crate) fn read_remote(target: &vmm::AddressSpace, va: u64, out: &mut [u8]) -> usize {
    const PAGE: u64 = hal::PAGE_SIZE_BYTES as u64;
    let mut read = 0;
    while read < out.len() {
        let Some(src) = va.checked_add(read as u64) else { break; };
        let count = (out.len() - read).min((PAGE - (src & (PAGE - 1))) as usize);
        let Some(page) = hal::UserVirtAddr::new(src & !(PAGE - 1)) else { break; };
        let Some(vma) = target.find_vma(page) else { break; };
        let access = if vma.prot.contains(vmm::VmaProt::READ) { vmm::FaultAccess::Read }
            else if vma.prot.contains(vmm::VmaProt::EXEC) { vmm::FaultAccess::Exec } else { break };
        if pmm::user_as::prefault_user_range_with_access(target, src & !(PAGE - 1), count as u64, access).is_err() { break; }
        // SAFETY: the source range was just faulted readable; the destination
        // is a kernel buffer distinct from the target's user pages.
        let n = unsafe { pmm::user_as::read_foreign_user(target, src, &mut out[read..read + count], true) };
        read += n;
        if n != count { break; }
    }
    read
}

fn copy_remote_process(read: bool, target: &vmm::AddressSpace, source: u64,
                       destination: u64, size: usize) -> usize {
    const PAGE: usize = hal::PAGE_SIZE_BYTES as usize;
    let mut copied = 0;
    let mut scratch = [0u8; PAGE];
    while copied < size {
        let Some(src) = source.checked_add(copied as u64) else { break; };
        let Some(dst) = destination.checked_add(copied as u64) else { break; };
        let count = (size - copied).min(PAGE);
        let n = if read {
            let n = read_remote(target, src, &mut scratch[..count]);
            if n != 0 && uaccess::copy_to_user(dst, &scratch[..n]).is_err() { break; }
            n
        } else {
            if uaccess::copy_from_user(&mut scratch[..count], src).is_err() { break; }
            write_remote(target, dst, &scratch[..count])
        };
        if n == 0 { break; }
        copied += n;
        if n != count { break; }
    }
    copied
}
