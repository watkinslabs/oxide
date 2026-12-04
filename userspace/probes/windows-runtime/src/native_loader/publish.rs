//! Open a Unix library with the process dynamic loader and publish its
//! Unix-call table. The dynamic loader owns mapping, relocation, TLS, IFUNC
//! and constructors; this code only observes the live object.
use std::ffi::{c_void, CStr, CString};
use std::mem::MaybeUninit;

use syscall::nt::NtService;
use syscall::nt_exec::NtWineUnixlibRegistration;
use syscall::nt_native_loader as abi;
use syscall::UserPtr;

const MEMORY_WINE_REGISTER_UNIXLIB: u64 = syscall::nt_wine_unix::MEMORY_WINE_REGISTER_UNIXLIB as u64;
const STATUS_FAILURE_MASK: u64 = 0xc000_0000;
/// `dladdr1` request returning the matched `Elf64_Sym`.
const RTLD_DL_SYMENT: libc::c_int = 1;
const MAX_TABLE_ENTRIES: usize = 4096;

/// A loaded library: dynamic-loader handle plus the selected table (0 for a
/// library that installed itself through its init entry).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Loaded { pub module: u64, pub funcs: u64 }

/// Bounds and entries of one exported table inside its loaded object.
#[derive(Clone, Debug, Eq, PartialEq)]
/// The exported call table in place: the kernel checks that it lies inside the
/// module and reads entries from that address on every call, so the
/// registration names the module's own array, never a copy.
pub(super) struct Table { pub base: u64, pub end: u64, pub entries: &'static [u64] }

/// Open `path` (`RTLD_NOW`), select the table the query asks for, publish it
/// through `register`, or run the init entry of a library exporting none.
/// Status per `31y§2`: an import nothing here serves → PROCEDURE_NOT_FOUND
/// (before the object is opened); no object → DLL_NOT_FOUND; neither entry →
/// ENTRYPOINT_NOT_FOUND; init or registration failure keeps its status. A
/// failed by-name load closes its handle.
pub fn load(path: &CStr, name: &[u8], flags: u32,
    register: impl FnOnce(&[u8], u64, u64, &[u64]) -> Result<(), u64>) -> Result<Loaded, u64> {
    super::imports::check(path)?;
    // SAFETY: `path` is NUL-terminated; RTLD_NOW completes relocation here.
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW) };
    if handle.is_null() { return Err(abi::STATUS_DLL_NOT_FOUND); }
    let result = publish(handle, name, flags, register);
    if result.is_err() && flags & abi::FLAG_BY_NAME != 0 {
        // SAFETY: `handle` is the live reference this call took.
        unsafe { libc::dlclose(handle); }
    }
    result
}

fn publish(handle: *mut c_void, name: &[u8], flags: u32,
    register: impl FnOnce(&[u8], u64, u64, &[u64]) -> Result<(), u64>) -> Result<Loaded, u64> {
    let module = handle as u64;
    let symbol = if flags & abi::FLAG_WOW64 != 0 { abi::WOW64_FUNCS_SYMBOL } else { abi::FUNCS_SYMBOL };
    let funcs = lookup(handle, symbol);
    if funcs != 0 {
        let table = table_at(funcs).ok_or(abi::STATUS_ENTRYPOINT_NOT_FOUND)?;
        register(name, table.base, table.end, table.entries)?;
        return Ok(Loaded { module, funcs });
    }
    let init = lookup(handle, abi::INIT_SYMBOL);
    if init == 0 { return Err(abi::STATUS_ENTRYPOINT_NOT_FOUND); }
    // SAFETY: an exported entry of the object the dynamic loader just
    // initialized; the init entry takes no arguments and returns NTSTATUS.
    let init: unsafe extern "C" fn() -> u32 = unsafe { std::mem::transmute(init) };
    match unsafe { init() } { 0 => Ok(Loaded { module, funcs: 0 }), status => Err(status as u64) }
}

/// Drop one reference on `module`. `Ok((funcs, wow64))` names each table the
/// close retired: nonzero only once the object left the process.
pub fn unload(module: u64) -> Result<(u64, u64), u64> {
    let handle = module as *mut c_void;
    let funcs = lookup(handle, abi::FUNCS_SYMBOL);
    let wow64 = lookup(handle, abi::WOW64_FUNCS_SYMBOL);
    let file = object_file([funcs, wow64].into_iter().find(|address| *address != 0).unwrap_or(0));
    // SAFETY: the caller's handle is passed through exactly as the query
    // supplied it; dlclose reports an unknown handle as failure.
    if unsafe { libc::dlclose(handle) } != 0 { return Err(abi::STATUS_INVALID_HANDLE); }
    let Some(file) = file else { return Ok((0, 0)); };
    // SAFETY: NUL-terminated path copied before the close; NOLOAD only probes.
    let again = unsafe { libc::dlopen(file.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    if again.is_null() { return Ok((funcs, wow64)); }
    // SAFETY: drops the reference the probe just took.
    unsafe { libc::dlclose(again); }
    Ok((0, 0))
}

fn lookup(handle: *mut c_void, symbol: &[u8]) -> u64 {
    // SAFETY: live dlopen handle and a NUL-terminated static symbol name.
    unsafe { libc::dlsym(handle, symbol.as_ptr().cast()) as u64 }
}

fn object_file(address: u64) -> Option<CString> {
    if address == 0 { return None; }
    let mut info = MaybeUninit::<libc::Dl_info>::zeroed();
    // SAFETY: dladdr writes only the caller-owned Dl_info.
    if unsafe { libc::dladdr(address as *const c_void, info.as_mut_ptr()) } == 0 { return None; }
    // SAFETY: nonzero dladdr initialized the record.
    let info = unsafe { info.assume_init() };
    if info.dli_fname.is_null() { return None; }
    // SAFETY: dli_fname is the loader's NUL-terminated object name.
    Some(unsafe { CStr::from_ptr(info.dli_fname) }.to_owned())
}

/// Locate the exported table at `address`: its size from the matched dynamic
/// symbol, its object's bounds from the loaded program headers containing it.
pub(super) fn table_at(address: u64) -> Option<Table> {
    let mut info = MaybeUninit::<libc::Dl_info>::zeroed();
    let mut sym: *const libc::Elf64_Sym = std::ptr::null();
    // SAFETY: dladdr1 writes the caller-owned Dl_info and the symbol pointer.
    let found = unsafe { libc::dladdr1(address as *const c_void, info.as_mut_ptr(),
        (&mut sym as *mut *const libc::Elf64_Sym).cast(), RTLD_DL_SYMENT) };
    if found == 0 || sym.is_null() { return None; }
    // SAFETY: nonzero dladdr1 left `sym` pointing into the object's
    // loader-owned dynamic symbol table.
    let size = unsafe { (*sym).st_size as usize };
    let count = size / std::mem::size_of::<u64>();
    if count == 0 || count > MAX_TABLE_ENTRIES || size % std::mem::size_of::<u64>() != 0 { return None; }
    let (base, end) = object_bounds(address)?;
    let table_end = address.checked_add(size as u64)?;
    if address < base || table_end > end { return None; }
    // SAFETY: the exported array lies inside the live object's bounds, and the
    // object stays mapped until its by-name handle is closed, which retires
    // the registration first.
    let entries: &'static [u64] = unsafe { std::slice::from_raw_parts(address as *const u64, count) };
    Some(Table { base, end, entries })
}

fn object_bounds(inside: u64) -> Option<(u64, u64)> {
    unsafe extern "C" fn visit(info: *mut libc::dl_phdr_info, _size: usize, opaque: *mut c_void) -> libc::c_int {
        // SAFETY: glibc passes a valid record for the callback's duration and
        // `opaque` is the exclusive result slot below.
        let (info, out) = unsafe { (&*info, &mut *(opaque as *mut (u64, Option<(u64, u64)>))) };
        let mut bounds = (u64::MAX, 0u64);
        for index in 0..info.dlpi_phnum as usize {
            // SAFETY: dlpi_phdr names dlpi_phnum entries.
            let phdr = unsafe { &*info.dlpi_phdr.add(index) };
            if phdr.p_type != libc::PT_LOAD { continue; }
            let start = (info.dlpi_addr as u64).wrapping_add(phdr.p_vaddr);
            bounds = (bounds.0.min(start), bounds.1.max(start.wrapping_add(phdr.p_memsz)));
        }
        if !(bounds.0 <= out.0 && out.0 < bounds.1) { return 0; }
        out.1 = Some(bounds);
        1
    }
    let mut out: (u64, Option<(u64, u64)>) = (inside, None);
    // SAFETY: the callback obeys the dl_iterate_phdr ABI; `out` outlives it.
    unsafe { libc::dl_iterate_phdr(Some(visit), (&mut out as *mut _) as *mut c_void); }
    out.1
}

/// Publish a module the process dynamic loader has mapped and initialized.
/// The kernel validates only ownership bounds and callable targets.
pub fn register_unixlib(name: &[u8], module_base: u64, module_end: u64, table: &[u64]) -> Result<(), u64> {
    if name.is_empty() || name.len() > abi::MAX_NAME as usize || name.iter().any(|byte| *byte == 0 || *byte > 0x7f)
        || module_base >= module_end || table.is_empty() || table.len() > MAX_TABLE_ENTRIES { return Err(abi::INVALID); }
    let name_ptr = UserPtr::new(name.as_ptr() as u64).map_err(|_| abi::INVALID)?;
    let table_ptr = UserPtr::new(table.as_ptr() as u64).map_err(|_| abi::INVALID)?;
    let request = NtWineUnixlibRegistration {
        name: name_ptr, name_len: name.len() as u32, _name_padding: 0,
        module_base, module_end, table: table_ptr, entry_count: table.len() as u32, _table_padding: 0,
    };
    // SAFETY: the request record and the slices it names outlive the call.
    let result = unsafe { libc::syscall(NtService::QueryVirtualMemory.entry() as libc::c_long,
        u64::MAX, module_base, MEMORY_WINE_REGISTER_UNIXLIB, (&request as *const NtWineUnixlibRegistration) as u64,
        std::mem::size_of::<NtWineUnixlibRegistration>() as u64, 0u64) };
    if result == -1 { return Err(abi::INVALID); }
    let status = result as u64;
    if status & STATUS_FAILURE_MASK != 0 { return Err(status); }
    Ok(())
}
