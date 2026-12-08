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
    // Every outcome, a refused handle or buffer included, reports the bytes
    // it moved, zero when it moved none.
    let (status, copied) = transfer(cur, read, &call.args);
    if call.args.a4 != 0 && uaccess::put_user_u64(call.args.a4, copied as u64).is_err() {
        return Some(STATUS_ACCESS_VIOLATION);
    }
    Some(status)
}

/// One read or write: the status and the bytes moved. A read needs the
/// VM-read right, a write the VM-write right, on a handle that names a
/// process; the address space is selected like every other memory
/// service's (`nt_process_handles::process_memory`). # C: O(size / page)
fn transfer(cur: &sched::Task, read: bool, args: &syscall::SyscallArgs) -> (u64, usize) {
    let desired_access = if read { PROCESS_VM_READ } else { PROCESS_VM_WRITE };
    let Ok(size) = usize::try_from(args.a3) else { return (STATUS_INVALID_PARAMETER, 0) };
    let space = match crate::nt_process_handles::process_memory(args.a0, cur, desired_access) { Ok(space) => space, Err(status) => return (status, 0) };
    let (source, destination) = copy_operands(read, args.a1, args.a2);
    let writable = |at: u64| size == 0 || crate::userbuf::validate_user_buf_writable(at, args.a3, 1).is_ok();
    let readable = |at: u64| size == 0 || crate::userbuf::validate_user_buf_readable(at, args.a3, 1).is_ok();
    let refused = if read { destination_fault_status(size, writable(destination)) }
        else { write_source_fault_status(size, readable(source)) };
    if let Some(status) = refused { return (status, 0); }
    let copied = if space.remote.is_none() {
        if !read { if let Some(status) = write_destination_fault_status(size, writable(destination)) { return (status, 0); } }
        elf_load::nt_memory::copy_current_process(read, source, destination, size).copied
    } else {
        copy_remote_process(read, &space.mm, source, destination, size)
    };
    (completion_status(size, copied), copied)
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
        let Some(vma) = target.find_vma(page) else { short_write(dst, SHORT_UNMAPPED, None); break; };
        if !vma.prot.contains(vmm::VmaProt::WRITE) { short_write(dst, SHORT_NOT_WRITABLE, Some(&vma)); break; }
        if pmm::user_as::prefault_user_range_with_access(target, dst & !(PAGE - 1), count as u64, vmm::FaultAccess::Write).is_err() {
            short_write(dst, SHORT_FAULT, Some(&vma));
            break;
        }
        // SAFETY: the target range was just faulted writable; the source is
        // a kernel buffer distinct from the target's user pages.
        let n = unsafe { pmm::user_as::write_foreign_user(target, dst, &bytes[written..written + count], false) };
        written += n;
        if n != count { short_write(dst, SHORT_COPY, Some(&vma)); break; }
    }
    written
}

/// Why a remote write stopped short: no mapping, no write right, the write
/// fault refused, or the copy itself stopped.
const SHORT_UNMAPPED: u64 = 1;
const SHORT_NOT_WRITABLE: u64 = 2;
const SHORT_FAULT: u64 = 3;
const SHORT_COPY: u64 = 4;

/// Name a remote write that stopped short and the mapping it stopped in. The
/// caller sees only a partial-copy warning, which the refusal trace does not
/// report. # C: O(1)
fn short_write(va: u64, reason: u64, vma: Option<&vmm::Vma>) {
    klog::write_raw(b"[WINDOWS-NT-REMOTE-WRITE-SHORT] va=");
    klog::write_hex_u64(va);
    klog::write_raw(b" reason=");
    klog::write_hex_u64(reason);
    if let Some(vma) = vma {
        klog::write_raw(b" vma=");
        klog::write_hex_u64(vma.start.as_u64());
        klog::write_raw(b"-");
        klog::write_hex_u64(vma.end.as_u64());
        klog::write_raw(b" prot=");
        klog::write_hex_u64(vma.prot.bits() as u64);
        klog::write_raw(b" may=");
        klog::write_hex_u64(vma.may_prot.bits() as u64);
        klog::write_raw(b" flags=");
        klog::write_hex_u64(vma.flags.bits() as u64);
        klog::write_raw(b" kernel-bytes=");
        klog::write_hex_u64(u64::from(matches!(vma.backing, vmm::VmaBacking::KernelBytes { .. })));
    }
    klog::write_raw(b"\n");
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
