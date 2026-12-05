//! TEB last-error writes and NtUser client-table checks used by the win32u
//! services the kernel serves.
#![cfg(target_os = "oxide-kernel")]
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const TEB_LAST_ERROR_OFFSET: u64 = 0x68;
use crate::nt_wine_window::pfn::{self, CLIENT_PROCS_BYTES as NTUSER_CLIENT_PROCS_BYTES, WORKERS_BYTES as NTUSER_WORKERS_BYTES};

pub(crate) fn validate_nt_user_pfn_table(base: u64, bytes: u64) -> bool {
    pfn::validate_table(base, bytes, |address| uaccess::get_user_u64(address).is_ok())
}

pub(crate) fn validate_nt_user_pfn_tables(a: u64, w: u64, workers: u64) -> bool {
    validate_nt_user_pfn_table(a, NTUSER_CLIENT_PROCS_BYTES)
        && validate_nt_user_pfn_table(w, NTUSER_CLIENT_PROCS_BYTES)
        && validate_nt_user_pfn_table(workers, NTUSER_WORKERS_BYTES)
}

/// # C: O(1) plus one usercopy into the TEB
pub(crate) fn set_last_win32_error(error: u64) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    let Some(address) = cur.nt_teb().checked_add(TEB_LAST_ERROR_OFFSET) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::put_user_u32(address, error as u32).is_err() { STATUS_INVALID_PARAMETER } else { 0 }
}
