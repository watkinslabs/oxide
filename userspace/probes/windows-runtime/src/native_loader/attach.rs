use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[derive(Debug)]
pub enum NativeLoaderError {
    InvalidInput,
    Host(io::Error),
    DynamicLoader(String),
    MissingAttach,
    AttachStatus(i32),
    Status(u64),
}

/// Attach the current libc thread to the already-created Oxide NT identity.
/// The source-owned Wine ntdll adapter exports this before any Unix library
/// is loaded, so constructors cannot observe a null `NtCurrentTeb`.
pub fn attach_native_thread(unixlib_path: &Path, teb: u64, peb: u64) -> Result<(), NativeLoaderError> {
    if teb == 0 || peb == 0 { return Err(NativeLoaderError::InvalidInput); }
    let ntdll_path = unixlib_path.parent().ok_or(NativeLoaderError::InvalidInput)?.join("ntdll.so");
    let path = CString::new(ntdll_path.as_os_str().as_bytes()).map_err(|_| NativeLoaderError::InvalidInput)?;
    let symbol = CString::new("wine_oxide_attach_thread").expect("static symbol has no NUL");
    // SAFETY: the path is a validated NUL-terminated owned string. Keeping
    // this handle live for the process lifetime keeps the attached ntdll
    // implementation and its pthread key alive.
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
    if handle.is_null() { return Err(NativeLoaderError::DynamicLoader(dlerror_message())); }
    // SAFETY: the source-owned adapter exports this exact two-address ABI.
    let attach = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
    if attach.is_null() { return Err(NativeLoaderError::MissingAttach); }
    let attach: unsafe extern "C" fn(u64, u64) -> i32 = unsafe { std::mem::transmute(attach) };
    // SAFETY: both addresses are kernel-validated canonical Oxide user
    // addresses and the adapter only records the current thread association.
    let status = unsafe { attach(teb, peb) };
    if status != 0 { return Err(NativeLoaderError::AttachStatus(status)); }
    Ok(())
}

pub(super) fn dlerror_message() -> String {
    // SAFETY: dlerror returns either null or a NUL-terminated diagnostic owned
    // by the dynamic loader and valid until the next loader operation.
    let message = unsafe { libc::dlerror() };
    if message.is_null() { return "dynamic loader returned no diagnostic".into(); }
    unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned()
}
