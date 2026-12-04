//! Unix-side `KeUserModeCallback` (`31fd§7`): enter the process's callback
//! dispatcher on the calling thread and wait for its `NtCallbackReturn`. The
//! kernel's synchronous callback owner runs the level; `ntdll.so`'s version
//! needs the hosted startup's syscall frame.
use std::ffi::c_void;
use syscall::{nt::NtService, nt_native_callback as abi};

/// Run user-mode callback `id` with the `len`-byte block at `args`; the
/// callback's reply pointer and length land in `*ret_ptr` and `*ret_len`.
/// # C: O(len) plus the callback
#[unsafe(no_mangle)]
pub unsafe extern "C" fn KeUserModeCallback(id: u32, args: *const c_void, len: u32, ret_ptr: *mut *mut c_void,
    ret_len: *mut u32) -> u32 {
    // SAFETY: the kernel copies `len` bytes from `args` and writes the two
    // caller-owned outputs; every address is validated there.
    let result = unsafe { libc::syscall(NtService::QueryVirtualMemory.entry() as libc::c_long, id as u64, args as u64,
        abi::INFO_CLASS, len as u64, ret_ptr as u64, ret_len as u64) };
    if result == -1 { abi::STATUS_INVALID_PARAMETER as u32 } else { result as u32 }
}
