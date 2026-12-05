//! Write-watch queries and virtual-memory information hints for the NT
//! personality.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};

use crate::nt_dispatch::{stack_argument, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY};

const STATUS_SUCCESS: u64 = 0;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
const STATUS_MEMORY_NOT_ALLOCATED: u64 = 0xc000_00a0;
const CURRENT_PROCESS: u64 = u64::MAX;
const WRITE_WATCH_FLAG_RESET: u64 = 1;

/// The services this module owns, `None` for any other. # C: O(1)
pub(crate) fn dispatch(call: NtCall) -> Option<u64> {
    Some(match call.service {
        NtService::NtGetWriteWatch => get_write_watch(call),
        NtService::NtSetInformationVirtualMemory => set_information(call),
        NtService::NtResetWriteWatch => reset_write_watch(call),
        _ => return None,
    })
}

/// `NtGetWriteWatch`. # C: O(range)
fn get_write_watch(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() || call.args.a0 != CURRENT_PROCESS { return STATUS_INVALID_PARAMETER; }
    if call.args.a1 & !WRITE_WATCH_FLAG_RESET != 0 || call.args.a3 == 0 || call.args.a4 == 0 || call.args.a5 == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(granularity) = stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return STATUS_INVALID_PARAMETER; };
    let (base, size) = match elf_load::nt_memory::normalize_protection_range(call.args.a2, call.args.a3) {
        Ok(range) => range, Err(_) => return STATUS_INVALID_PARAMETER,
    };
    let cap = match uaccess::get_user_u64(call.args.a5) { Ok(n) if n != 0 && n <= usize::MAX as u64 => n as usize, _ => return STATUS_INVALID_PARAMETER };
    let pages = match mm.query_write_watch(base.as_u64(), size, cap, call.args.a1 & WRITE_WATCH_FLAG_RESET != 0) {
        Ok(pages) => pages, Err(vmm::Error::Inval) => return STATUS_INVALID_PARAMETER, Err(_) => return STATUS_NO_MEMORY,
    };
    if crate::userbuf::validate_user_buf_writable(granularity, 4, 4).is_err() || uaccess::put_user_u32(granularity, hal::PAGE_SIZE_BYTES as u32).is_err() { return STATUS_ACCESS_VIOLATION; }
    if crate::userbuf::validate_user_buf_writable(call.args.a4, (pages.len() * 8) as u64, 8).is_err() { return STATUS_ACCESS_VIOLATION; }
    for (i, page) in pages.iter().enumerate() { if uaccess::put_user_u64(call.args.a4 + (i as u64) * 8, *page).is_err() { return STATUS_ACCESS_VIOLATION; } }
    if uaccess::put_user_u64(call.args.a5, pages.len() as u64).is_err() { return STATUS_ACCESS_VIOLATION; }
    return STATUS_SUCCESS;

}

/// `NtSetInformationVirtualMemory`. # C: O(range)
fn set_information(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    // Six declared arguments: process, class, range count, range array,
    // information buffer, information length. The last is a ULONG in a
    // frame word; the count beside it is pointer-sized.
    let length = stack_argument(crate::nt_memory_args::SET_INFORMATION_MEMORY_LENGTH_ARG).unwrap_or(0);
    if let Some(status) = crate::nt_memory_args::set_information_refusal(call.args.a1, call.args.a2, call.args.a4, length) {
        return status;
    }
    if call.args.a3 == 0 { return STATUS_ACCESS_VIOLATION; }
    // A prefetch names memory to make resident. Every range is validated
    // before any of them is acted on, and a hint that this kernel's
    // fault path satisfies on demand leaves the ranges as they were.
    let mut index = 0u64;
    while index < call.args.a2 {
        let Some(address) = crate::nt_memory_args::range_entry_bytes_address(call.args.a3, index) else {
            return STATUS_ACCESS_VIOLATION;
        };
        let Ok(bytes) = uaccess::get_user_u64(address) else { return STATUS_ACCESS_VIOLATION; };
        if let Some(status) = crate::nt_memory_args::range_entry_refusal(bytes) { return status; }
        index += 1;
    }
    return STATUS_SUCCESS;

}

/// `NtResetWriteWatch`. # C: O(range)
fn reset_write_watch(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() || call.args.a0 != CURRENT_PROCESS || call.args.a1 == 0 || call.args.a2 == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(end) = call.args.a1.checked_add(call.args.a2) else { return STATUS_INVALID_PARAMETER; };
    // SAFETY: this syscall runs on the current task; cloning its mm pins
    // the VMA tree for the duration of the read-only validation.
    let Some(mm) = (unsafe { cur.mm_ref() }).map(|mm| mm.clone()) else { return STATUS_INVALID_PARAMETER; };
    let Some(base) = hal::UserVirtAddr::new(call.args.a1) else { return STATUS_INVALID_PARAMETER; };
    let Some(vma) = mm.find_vma(base) else { return STATUS_MEMORY_NOT_ALLOCATED; };
    if end > vma.end.as_u64() { return STATUS_INVALID_PARAMETER; }
    // The VMM has not yet acquired a per-page write-watch owner. Do not
    // report success for an operation that would leave dirty state intact.
    return STATUS_NOT_IMPLEMENTED;

}
