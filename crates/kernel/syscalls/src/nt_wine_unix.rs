//! Native owner for Wine's private Unix-call ABI.
//!
//! The handle is an opaque Oxide table identity, not a userspace function
//! pointer. This keeps the transition safe while preserving Wine's ABI.

use syscall::nt::{NtCall, NtService};
use syscall::nt_wine_unix::WineUnixFunction;
use crate::nt_time_common::NT_EPOCH_100NS;

mod console;
mod device;
mod mapping;
mod server;
use server::*;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_IMAGE_FORMAT: u64 = 0xc000_007b;
const STATUS_DLL_NOT_FOUND: u64 = 0xc000_0135;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
#[cfg(test)]
const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;
const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const STATUS_CONFLICTING_ADDRESSES: u64 = 0xc000_0018;
const STATUS_MEMORY_NOT_ALLOCATED: u64 = 0xc000_00a0;
const STATUS_INVALID_ADDRESS: u64 = 0xc000_0141;
const STATUS_MUTANT_NOT_OWNED: u64 = 0xc000_0046;
const STATUS_SEMAPHORE_LIMIT_EXCEEDED: u64 = 0xc000_0047;
fn log_unix_failure(stage: &[u8], status: u64) {
    klog::write_raw(b"[WINDOWS-NT-UNIX-FAIL] stage=");
    klog::write_raw(stage);
    klog::write_raw(b" status=");
    klog::write_hex_u64(status);
    klog::write_raw(b"\n");
}
const WINE_LOAD_SO_DLL_PARAMS_BYTES: u64 = 24;
const WINE_LOAD_SO_DLL_MODULE_OFFSET: u64 = 16;
const WINE_LOAD_SO_DLL_NAME_LENGTH_OFFSET: u64 = 0;
const WINE_LOAD_SO_DLL_NAME_MAXIMUM_OFFSET: u64 = 2;
const WINE_LOAD_SO_DLL_NAME_BUFFER_OFFSET: u64 = 8;

const UNW_FLAG_MASK: u32 = 0x7;

const SERVER_REQ_CLOSE_HANDLE: u32 = 21;
const SERVER_REQ_CREATE_EVENT: u32 = 30;
const SERVER_REQ_EVENT_OP: u32 = 31;
const SERVER_REQ_QUERY_EVENT: u32 = 32;
#[cfg(test)]
const SERVER_HEADER_BYTES: u64 = 12;
const SERVER_REQUEST_SIZE: u64 = 4;
const SERVER_REPLY_SIZE: u64 = 8;
const SERVER_HANDLE: u64 = 12;
const SERVER_EVENT_OP: u64 = 16;
const SERVER_EVENT_MANUAL_RESET: u64 = 16;
const SERVER_EVENT_INITIAL_STATE: u64 = 20;
const SERVER_REPLY_HANDLE: u64 = 8;
const SERVER_REPLY_STATE: u64 = 8;
const SERVER_REPLY_MANUAL_RESET: u64 = 8;
const SERVER_REPLY_EVENT_STATE: u64 = 12;
const EVENT_MODIFY_STATE: u32 = 0x0002;
const EVENT_QUERY_STATE: u32 = 0x0001;
const MUTANT_QUERY_STATE: u32 = 0x0001;
const SEMAPHORE_MODIFY_STATE: u32 = 0x0002;
const SEMAPHORE_QUERY_STATE: u32 = 0x0001;
const SERVER_REQ_CREATE_MUTEX: u32 = 36;
const SERVER_REQ_RELEASE_MUTEX: u32 = 37;
const SERVER_REQ_QUERY_MUTEX: u32 = 39;
const SERVER_REQ_CREATE_SEMAPHORE: u32 = 40;
const SERVER_REQ_RELEASE_SEMAPHORE: u32 = 41;
const SERVER_REQ_QUERY_SEMAPHORE: u32 = 42;
const SERVER_SYNC_ACCESS: u64 = 12;
const SERVER_SYNC_VALUE: u64 = 16;
const SERVER_SYNC_VALUE_TWO: u64 = 20;
const SERVER_REPLY_VALUE: u64 = 8;
const SERVER_REPLY_VALUE_TWO: u64 = 12;
const SERVER_REPLY_VALUE_THREE: u64 = 16;
const SERVER_REQ_SELECT: u32 = 29;
const SERVER_REQ_CREATE_MAPPING: u32 = 63;
const SERVER_REQ_OPEN_MAPPING: u32 = 64;
const SERVER_REQ_GET_MAPPING_INFO: u32 = 65;
const SERVER_REQ_GET_IMAGE_MAP_ADDRESS: u32 = 66;
const SERVER_REQ_MAP_VIEW: u32 = 67;
const SERVER_REQ_MAP_IMAGE_VIEW: u32 = 69;
const SERVER_REQ_GET_IMAGE_VIEW_INFO: u32 = 70;
const SERVER_REQ_UNMAP_VIEW: u32 = 71;
const SERVER_REQ_GET_NEXT_CONSOLE_REQUEST: u32 = 60;
const SERVER_SEC_IMAGE: u32 = 0x0100_0000;
const SERVER_SELECT_WAIT: u32 = 1;
const SERVER_SELECT_WAIT_ALL: u32 = 2;
const SERVER_SELECT_ALERTABLE: u32 = 1;
const SERVER_SELECT_MAX_HANDLES: u32 = 64;
const SERVER_DATA_COUNT: u64 = 64;
/// Reply header: variable-data size the server wrote.
const SERVER_REPLY_DATA_SIZE: u64 = 4;
/// Caller's variable-reply buffer pointer in the request record.
const SERVER_REPLY_DATA: u64 = 72;
const SERVER_DATA_ZERO_PTR: u64 = 80;
const SERVER_DATA_ZERO_SIZE: u64 = 88;
const SERVER_DATA_ONE_PTR: u64 = 96;
const SERVER_DATA_ONE_SIZE: u64 = 104;
const SERVER_APC_RESULT_BYTES: u32 = 40;
const SERVER_SELECT_TIMEOUT: u64 = 24;
const SERVER_SELECT_REPLY_SIGNALED: u64 = 12;
const SERVER_TIMEOUT_INFINITE: u64 = 0x7fff_ffff_ffff_ffff;
const SERVER_MAPPING_ACCESS_WRITE: u32 = 0x0002;
/// `SECTION_MAP_READ`: the right an image address or image view needs.
const SERVER_SECTION_MAP_READ: u32 = 0x0004;
const SERVER_MAPPING_MAX_BYTES: u64 = 1 << 36;
const WINE_OBJ_INHERIT: u32 = 0x0000_0002;
const NT_HANDLE_INHERIT: u32 = 0x0000_0001;

fn wine_arg(base: u64, offset: u64) -> Option<u64> { base.checked_add(offset) }

/// Validate the complete x86-64 `load_so_dll_params` envelope and return its
/// nested module-output pointer location. The complete object must remain
/// addressable even though the loader reads only its two nested fields.
/// # C: O(1)
fn load_so_dll_output_address(args: u64) -> Result<u64, u64> {
    if args == 0 || args.checked_add(WINE_LOAD_SO_DLL_PARAMS_BYTES).is_none() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    wine_arg(args, WINE_LOAD_SO_DLL_MODULE_OFFSET).ok_or(STATUS_INVALID_PARAMETER)
}

/// Validate Wine's embedded `UNICODE_STRING` without reading its pointed-to
/// name. The native Unixlib owner receives the same bounded string contract;
/// it must not inherit malformed length or null-pointer state from the shim.
/// # C: O(1)
fn load_so_dll_request_valid(name_length: u16, name_maximum: u16,
    name_buffer: u64, module_output: u64) -> bool {
    name_length & 1 == 0 && name_maximum & 1 == 0 && name_length <= name_maximum
        && (name_maximum == 0 || name_buffer != 0) && module_output != 0
}

/// `load_so_dll` names a Winelib module: an ELF library carrying a PE
/// builtin. The NT personality maps PE modules only (`31e§1`); every module
/// the runtime ships is a PE file `LdrLoadDll` maps itself, so an existing
/// file is never a loadable Winelib module and a missing one is not found.
/// # C: O(1)
fn load_so_dll_status(exists: bool) -> u64 {
    if exists { STATUS_INVALID_IMAGE_FORMAT } else { STATUS_DLL_NOT_FOUND }
}

/// Convert the Linux-shaped result of the shared usermode-helper owner to the
/// result Wine's `spawnvp` ABI exposes: a negated exec errno, or an 8-bit exit
/// value. A signal death is Wine's historical 255 result.
fn wine_spawn_result(result: i32) -> u64 {
    if result < 0 { return crate::nt_file_policy::status_from_errno(result as i64); }
    if result & 0x7f != 0 { return 255; }
    ((result >> 8) & 0xff) as u64
}

#[cfg(target_os = "oxide-kernel")]
fn wine_spawnvp(args: u64) -> u64 {
    const ARGV: u64 = 0;
    const WAIT: u64 = 8;
    if args == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(argv_address) = wine_arg(args, ARGV) else { return STATUS_INVALID_PARAMETER; };
    let Some(wait_address) = wine_arg(args, WAIT) else { return STATUS_INVALID_PARAMETER; };
    let Ok(argv) = uaccess::get_user_u64(argv_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(wait) = uaccess::get_user_u32(wait_address) else { return STATUS_INVALID_PARAMETER; };
    if argv == 0 { return STATUS_INVALID_PARAMETER; }

    let mut argv_owned = alloc::vec::Vec::new();
    let mut total = 0;
    if crate::execve_common::read_user_string_vector(argv, &mut argv_owned, &mut total).is_err()
        || argv_owned.is_empty() || argv_owned[0].is_empty() { return STATUS_INVALID_PARAMETER; }
    let argv_refs: alloc::vec::Vec<&[u8]> = argv_owned.iter().map(|value| value.as_slice()).collect();
    let env_owned = sched::live::current().and_then(|task| task.environ()).map(|value|
        value.into_bytes().split(|&byte| byte == 0).filter(|value| !value.is_empty()).map(|value| value.to_vec()).collect::<alloc::vec::Vec<_>>())
        .unwrap_or_else(|| umh::env::UPCALL_ENV.iter().map(|value| value.to_vec()).collect());
    let env_refs: alloc::vec::Vec<&[u8]> = env_owned.iter().map(|value| value.as_slice()).collect();
    let mode = if wait == 0 { umh::UMH_NO_WAIT } else { umh::UMH_WAIT_PROC };
    let result = umh::call_usermodehelper(&argv_owned[0], &argv_refs, &env_refs, mode);
    if mode == umh::UMH_NO_WAIT && result == 0 { STATUS_SUCCESS } else { wine_spawn_result(result) }
}

#[cfg(not(target_os = "oxide-kernel"))]
fn wine_spawnvp(_args: u64) -> u64 { STATUS_NOT_IMPLEMENTED }

/// Validate and locate one entry in the address-space-owned Wine Unixlib table.
/// The table was decoded at admission; dispatch reads no user table memory.
/// # C: O(log N)
fn lookup_unixlib_entry(root: u64, table_address: u64, entry: u64) -> Result<u64, u64> {
    let Some(descriptor) = elf_load::elf_modules::unixlib_descriptor_for_table(root, table_address) else {
        // The reference dispatcher reads the entry slot `table + 8 * code`
        // and calls through it. A slot below the first mappable user page is
        // a read that faults, answered as an access violation: that is the
        // call a module makes on the zero handle its failed init left. Any
        // other unpublished table is refused without being read.
        let slot = entry.checked_mul(core::mem::size_of::<u64>() as u64).and_then(|off| table_address.checked_add(off));
        return Err(if slot.is_some_and(|slot| slot < vmm::MIN_USER_VA) { STATUS_ACCESS_VIOLATION } else { STATUS_INVALID_PARAMETER });
    };
    if descriptor.entry_count == 0 || descriptor.module_base >= descriptor.module_end {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let table_bytes = descriptor.entry_count.checked_mul(core::mem::size_of::<u64>() as u64)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let table_end = descriptor.table_address.checked_add(table_bytes)
        .ok_or(STATUS_ACCESS_VIOLATION)?;
    if descriptor.table_address < descriptor.module_base || table_end > descriptor.module_end {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if entry >= descriptor.entry_count {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let target = descriptor.entries.get(entry as usize).copied().ok_or(STATUS_ACCESS_VIOLATION)?;
    if target == 0 || !descriptor.executable_ranges.iter().any(|(start, end)| target >= *start && target < *end) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    Ok(target)
}

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
fn enter_x64_native_unix_call(callable: u64, call: NtCall) -> Result<(), u64> {
    let frame = hal_x86_64::current_pt_regs();
    if frame.is_null() { return Err(STATUS_INVALID_PARAMETER); }
    // SAFETY: current_pt_regs is this task's live syscall frame and the NT
    // dispatcher exclusively owns it until the architecture epilogue returns.
    let (return_rip, syscall_rsp) = unsafe { ((*frame).rip, (*frame).rsp) };
    let handoff = pe::nt_stub::prepare_x64_unix_call(
        call.args.a0, call.args.a1, call.args.a2, callable,
        return_rip, syscall_rsp, hal::USER_VA_END,
    ).ok_or(STATUS_INVALID_PARAMETER)?;
    let native_rsp = pe::nt_stub::native_x64_call_rsp(handoff.syscall_rsp, hal::USER_VA_END)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if uaccess::put_user_u64(native_rsp, handoff.return_rip).is_err() {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    // SAFETY: the frame remains live on this task's syscall stack until the
    // epilogue consumes it; the validated user stack receives one return slot.
    unsafe {
        (*frame).rip = handoff.callable;
        (*frame).rsp = native_rsp;
        (*frame).rdi = handoff.args;
    }
    Ok(())
}

#[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
fn enter_aarch64_native_unix_call(callable: u64, call: NtCall) -> Result<(), u64> {
    let frame = crate::arch_frame::current_svc_frame();
    if frame.is_null() { return Err(STATUS_INVALID_PARAMETER); }
    // SAFETY: current_svc_frame is this task's live SVC frame and the NT
    // dispatcher exclusively owns it until the exception-return epilogue.
    unsafe {
        if (*frame).elr_el1 == 0 || (*frame).sp_el0 == 0 || callable == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // AAPCS64 passes the Unixlib request in x0. Wine's saved x30 remains
        // the return link to its existing user-stack epilogue.
        (*frame).elr_el1 = callable;
        (*frame).gp[0] = call.args.a2;
    }
    Ok(())
}


#[cfg(target_os = "oxide-kernel")]
fn write_unix_debug(args: u64) -> u64 {
    const STRING: u64 = 0;
    const LENGTH: u64 = 8;
    // The runtime's debug output is the process's own standard error, the
    // same descriptor the loader-side writer uses; the answer is write()'s.
    const STDERR: u64 = 2;
    if args == 0 { return STATUS_INVALID_PARAMETER; }
    let (Some(string_address), Some(length_address)) = (wine_arg(args, STRING), wine_arg(args, LENGTH)) else { return STATUS_INVALID_PARAMETER; };
    let Ok(pointer) = uaccess::get_user_u64(string_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(length) = uaccess::get_user_u32(length_address) else { return STATUS_INVALID_PARAMETER; };
    let written = crate::s001_write::sys_write(&syscall::SyscallArgs { a0: STDERR, a1: pointer, a2: u64::from(length), a3: 0, a4: 0, a5: 0 });
    if written < 0 { u64::MAX } else { written as u64 }
}

#[cfg(not(target_os = "oxide-kernel"))]
fn write_unix_debug(_args: u64) -> u64 { STATUS_INVALID_PARAMETER }

/// The builtin-ELF unwind slot. Its caller falls back to the runtime's own PE
/// unwinder for exactly one status and propagates every other one out of the
/// frame walk, so a malformed request refuses through the same answer rather
/// than aborting the exception dispatch that asked.
#[cfg(target_os = "oxide-kernel")]
fn validate_builtin_unwind(args: u64) -> u64 {
    use crate::nt_wine_unwind::{unwind_status, UnwindRefusal};
    if args == 0 { return unwind_status(Err(UnwindRefusal::MalformedRequest)); }
    let Ok(unwind_type) = uaccess::get_user_u32(args) else { return unwind_status(Err(UnwindRefusal::MalformedRequest)); };
    if !valid_unwind_type(unwind_type) { return unwind_status(Err(UnwindRefusal::MalformedRequest)); }
    crate::nt_wine_unwind::dispatch(args)
}

#[cfg(target_os = "oxide-kernel")]
fn load_so_dll(args: u64) -> u64 {
    let Ok(module_output) = load_so_dll_output_address(args) else { return STATUS_INVALID_PARAMETER; };
    let Some(length_address) = wine_arg(args, WINE_LOAD_SO_DLL_NAME_LENGTH_OFFSET) else { return STATUS_INVALID_PARAMETER; };
    let Some(maximum_address) = wine_arg(args, WINE_LOAD_SO_DLL_NAME_MAXIMUM_OFFSET) else { return STATUS_INVALID_PARAMETER; };
    let Some(buffer_address) = wine_arg(args, WINE_LOAD_SO_DLL_NAME_BUFFER_OFFSET) else { return STATUS_INVALID_PARAMETER; };
    let Ok(name_length) = uaccess::get_user_u16(length_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(name_maximum) = uaccess::get_user_u16(maximum_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(name_buffer) = uaccess::get_user_u64(buffer_address) else { return STATUS_INVALID_PARAMETER; };
    if !load_so_dll_request_valid(name_length, name_maximum, name_buffer, module_output) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut bytes = alloc::vec![0u8; name_length as usize];
    if uaccess::copy_from_user(&mut bytes, name_buffer).is_err() { return STATUS_INVALID_PARAMETER; }
    let units: alloc::vec::Vec<u16> = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let exists = crate::nt_path::decode_utf16(&units).and_then(|name| crate::nt_path::normalize_path(&name))
        .is_some_and(|path| crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path, crate::nt_path::windows_lookup_flags()).is_ok());
    load_so_dll_status(exists)
}

#[cfg(not(target_os = "oxide-kernel"))]
fn load_so_dll(_args: u64) -> u64 { STATUS_NOT_IMPLEMENTED }

#[cfg(not(target_os = "oxide-kernel"))]
fn validate_builtin_unwind(args: u64) -> u64 {
    use crate::nt_wine_unwind::{unwind_status, UnwindRefusal};
    let _ = args;
    unwind_status(Err(UnwindRefusal::UnsupportedMachine))
}

#[path = "nt_wine_unix/runtime_table.rs"]
pub mod runtime_table;

/// Wine's `unixlib_handle_t` is a table identity. Only the native table may
/// consume it; arbitrary user pointers are rejected before dispatch.
fn dispatch_for_address_space(root: u64, call: NtCall) -> u64 {
    if call.service != NtService::WineUnixCall {
        return STATUS_INVALID_PARAMETER;
    }
    // The runtime module's fixed bootstrap handle names the kernel's own
    // function table: those eight functions are implemented here, so the call
    // is answered without consulting — or requiring — any guest object's
    // published table.
    let table_address = match runtime_table::owner_of(call.args.a0, syscall::nt::WINE_UNIXLIB_HANDLE) {
        runtime_table::UnixCallOwner::Kernel => {
            if !runtime_table::runtime_index_valid(call.args.a1) {
                log_unix_failure(b"runtime-table-index", STATUS_INVALID_PARAMETER);
                return STATUS_INVALID_PARAMETER;
            }
            return serve_runtime_unix_call(call);
        }
        runtime_table::UnixCallOwner::Published(table_address) => table_address,
    };
    let callable = match lookup_unixlib_entry(root, table_address, call.args.a1) {
        Ok(callable) => callable,
        Err(status) => { log_unix_failure(b"lookup", status); return status; }
    };
    // A published table belongs to the guest object that registered it: the
    // call enters that object's own function rather than being answered here.
    #[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
    {
        #[cfg(feature = "debug-syscall")]
        {
            klog::write_raw(b"[WINDOWS-NT-UNIX] native handle=");
            klog::write_hex_u64(call.args.a0);
            klog::write_raw(b" code=");
            klog::write_hex_u64(call.args.a1);
            klog::write_raw(b" args=");
            klog::write_hex_u64(call.args.a2);
            klog::write_raw(b" callable=");
            klog::write_hex_u64(callable);
            klog::write_raw(b"\n");
        }
        if let Err(status) = enter_x64_native_unix_call(callable, call) {
            log_unix_failure(b"native-handoff", status);
            return status;
        }
        crate::nt_milestone::unix_entry();
        return STATUS_SUCCESS;
    }
    #[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
    {
        if let Err(status) = enter_aarch64_native_unix_call(callable, call) { return status; }
        crate::nt_milestone::unix_entry();
        return STATUS_SUCCESS;
    }
    // A hosted build cannot enter user code; the admitted call is answered by
    // the same typed function table the tests exercise.
    #[cfg(not(target_os = "oxide-kernel"))]
    { let _ = callable; serve_runtime_unix_call(call) }
}

/// Answer one Unix call out of the kernel's own function table. This is the
/// whole implementation behind the runtime module's fixed handle: no guest
/// object supplies these functions, so none has to be loaded for them to work.
/// # C: O(1) plus the selected function
fn serve_runtime_unix_call(call: NtCall) -> u64 {
    crate::nt_milestone::unix_entry();
    match WineUnixFunction::decode(call.args.a1) {
        Some(WineUnixFunction::LoadSoDll) => load_so_dll(call.args.a2),
        Some(WineUnixFunction::UnwindBuiltinDll) => validate_builtin_unwind(call.args.a2),
        // unix_wine_dbg_write: `{ const char *str; size_t len; }`.
        // Logging ownership is added with the kernel console bridge; reject
        // malformed requests now rather than dereferencing an untrusted ptr.
        Some(WineUnixFunction::WineDbgWrite) => write_unix_debug(call.args.a2),
        Some(WineUnixFunction::WineServerFdToHandle) => unix_fd_to_handle(call.args.a2),
        Some(WineUnixFunction::WineServerHandleToFd) => unix_handle_to_fd(call.args.a2),
        Some(WineUnixFunction::WineServerCall) => {
            let status = server_call(call.args.a2);
            if status == STATUS_SUCCESS { crate::nt_milestone::server_entry(); }
            status
        }
        Some(WineUnixFunction::WineSpawnVp) => wine_spawnvp(call.args.a2),
        // unix_system_time_precise: writes one Windows 100ns timestamp.
        Some(WineUnixFunction::SystemTimePrecise) => {
            if call.args.a2 == 0 { return STATUS_INVALID_PARAMETER; }
            // Wine's unix_system_time_precise returns Windows epoch-relative
            // 100ns units; CLOCK_REALTIME is the canonical Linux owner.
            let ticks = windows_time_ticks(timekeeper::realtime_ns());
            if uaccess::put_user_u64(call.args.a2, ticks).is_err() { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
        }
        // The remaining entries require Wine's server protocol or a Unix
        // module loader and are deliberately kept behind this typed boundary.
        _ => STATUS_NOT_IMPLEMENTED,
    }
}

/// Enter the native Wine Unix-call boundary for the current address space.
/// # C: O(log N)
pub(crate) fn dispatch(call: NtCall) -> u64 {
    #[cfg(target_os = "oxide-kernel")]
    {
        let Some(current) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        let Some(mm) = current.clone_mm() else { return STATUS_INVALID_PARAMETER; };
        return dispatch_for_address_space(mm.root_pa(), call);
    }
    #[cfg(not(target_os = "oxide-kernel"))]
    { dispatch_for_address_space(0, call) }
}

#[cfg(test)]
mod tests;
