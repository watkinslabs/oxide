//! Kernel-entered loader callback: the kernel resolves the library path and
//! enters this helper as a `31fd` `Routine`; it answers one NTSTATUS through
//! `NtCallbackReturn` and leaves its reply in the request record.
use std::ffi::CStr;
use syscall::{nt::NtService, nt_native_loader as abi};

/// Register the helper with the kernel. Runs after native NTDLL attachment
/// and the native thread factory, before the first PE instruction.
pub fn install() -> Result<(), u64> {
    // SAFETY: REGISTER validates both addresses as executable user code.
    let result = unsafe { libc::syscall(NtService::QueryVirtualMemory.entry() as libc::c_long,
        abi::REGISTER, super::platform::entry as *const () as u64, abi::INFO_CLASS,
        super::platform::complete as *const () as u64, abi::VERSION as u64, 0u64) };
    match result { 0 => Ok(()), -1 => Err(abi::INVALID), status => Err(status as u64) }
}

/// One request. # Safety: `request` is null or the kernel's copied record,
/// live until the callback returns.
pub(super) unsafe fn serve(request: *mut abi::Request) -> u64 {
    if request.is_null() { return abi::INVALID; }
    // SAFETY: caller contract above.
    let request = unsafe { &mut *request };
    if !request.valid() { return abi::INVALID; }
    match request.op {
        abi::OP_LOAD => {
            // SAFETY: valid() bounded both lengths; the kernel placed each
            // NUL-terminated copy at the pointer it names.
            let (path, name) = unsafe { (CStr::from_ptr(request.path as *const _), CStr::from_ptr(request.name as *const _)) };
            if path.to_bytes().len() != request.path_len as usize || name.to_bytes().len() != request.name_len as usize { return abi::INVALID; }
            match super::publish::load(path, name.to_bytes(), request.flags, super::publish::register_unixlib) {
                Ok(loaded) => { request.module = loaded.module; request.funcs = loaded.funcs; abi::SUCCESS }
                Err(status) => status,
            }
        }
        abi::OP_UNLOAD => match super::publish::unload(request.module) {
            Ok((funcs, wow64)) => { request.funcs = funcs; request.wow64_funcs = wow64; abi::SUCCESS }
            Err(status) => status,
        },
        _ => abi::INVALID,
    }
}
