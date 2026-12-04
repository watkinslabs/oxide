//! Unix-side system threads (`31n§2`): `PsCreateSystemThread` creates an NT
//! thread of this process through the kernel's one creation owner, whose
//! pthread runs the native start routine instead of entering PE;
//! `PsTerminateSystemThread` ends the calling one. Both are exported by the
//! bootstrap image ahead of `ntdll.so`, whose versions need a Wine server.
use std::ffi::c_void;
use syscall::{nt::NtService, nt_native_thread as abi};

/// `CLIENT_ID`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientId { pub process: u64, pub thread: u64 }

/// `ThreadBasicInformation` class and its record: exit status, TEB, then the client id.
const THREAD_BASIC_INFORMATION: u64 = 0;
const THREAD_BASIC_BYTES: usize = 48;
const CLIENT_ID_OFFSET: usize = 16;
const CURRENT_THREAD: u64 = u64::MAX - 1;
const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;

/// Create a system thread running `start(parameter)`; the new handle in
/// `*handle`, its client id in `*id` when asked. `attr` and `process` are
/// the caller's own process, as for every Unix-side caller.
/// # C: O(1) plus thread creation
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PsCreateSystemThread(handle: *mut u64, access: u32, _attr: *const c_void, _process: u64,
    id: *mut ClientId, start: Option<unsafe extern "C" fn(*mut c_void)>, parameter: *mut c_void) -> u32 {
    let Some(start) = start else { return abi::INVALID as u32; };
    if handle.is_null() { return STATUS_ACCESS_VIOLATION; }
    let status = super::platform::call(abi::CREATE_SYSTEM, handle as u64, start as usize as u64, parameter as u64, access as u64);
    if status != abi::SUCCESS || id.is_null() { return status as u32; }
    let mut basic = [0u8; THREAD_BASIC_BYTES];
    // SAFETY: the handle was just written by the kernel; the record buffer
    // is this frame's own and its length is passed.
    let queried = unsafe { libc::syscall(NtService::QueryInformationThread.entry() as libc::c_long, *handle,
        THREAD_BASIC_INFORMATION, basic.as_mut_ptr() as u64, THREAD_BASIC_BYTES as u64, 0u64) };
    if queried != 0 { return queried as u32; }
    let word = |at: usize| u64::from_le_bytes(basic[at..at + 8].try_into().unwrap());
    // SAFETY: caller-supplied CLIENT_ID output, non-null above.
    unsafe { *id = ClientId { process: word(CLIENT_ID_OFFSET), thread: word(CLIENT_ID_OFFSET + 8) }; }
    abi::SUCCESS as u32
}

/// End the calling thread with `status`: a system (or native-entered)
/// thread resumes its saved continuation, which releases it through libc;
/// any other thread is terminated as an NT thread. Never returns.
/// # C: O(1)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PsTerminateSystemThread(status: u32) -> u32 {
    loop {
        let _ = super::platform::call(abi::RETURN, status as u64, 0, 0, 0);
        // SAFETY: terminating the current thread takes no caller memory.
        unsafe { libc::syscall(NtService::TerminateThread.entry() as libc::c_long, CURRENT_THREAD, status as u64, 0u64, 0u64, 0u64, 0u64); }
    }
}
