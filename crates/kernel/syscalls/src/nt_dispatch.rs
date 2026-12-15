//! NT personality entry boundary; Linux remains separate.
use syscall::{nt, SyscallArgs}; use syscall::nt::NtCall;
#[cfg(target_os = "oxide-kernel")] use syscall::nt::NtObjectCall;
#[cfg(target_os = "oxide-kernel")] use syscall::UserPtr;
#[cfg(target_os = "oxide-kernel")]
use syscall::nt::NtMemoryCall;

const MEMORY_MAPPED_FILENAME_INFORMATION: u32 = 2;
const UNICODE_STRING_BYTES: u64 = 16;
const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;

/// Accept the zero-entry extended-parameter form used by the current-process
/// mapping path. Nonzero entries need an extended-parameter owner and remain
/// outside this bounded contract. The count is a `ULONG` in a frame word, so
/// only its low half is the count the caller passed. # C: O(1)
pub fn map_view_ex_parameters_admitted(parameters: u64, count: u64) -> bool {
    let count = crate::nt_ulong::ulong(count);
    count == 0 || (count == 1 && parameters != 0)
}

/// NtCreateSectionEx forwards section creation without consuming its parameter
/// array, so neither the array nor its count reaches a decision. # C: O(1)
pub fn create_section_ex_parameters_admitted(_parameters: u64, _count: u64) -> bool { true }

/// Decode one NT personality entry without making it visible to Linux routes.
/// # C: O(1)
pub fn decode_entry(entry: u64, args: SyscallArgs) -> Option<NtCall> {
    nt::decode_entry(entry, args)
}
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn stack_argument(index: usize) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    {
        let frame = hal_x86_64::current_pt_regs();
        if frame.is_null() { return None; }
        // SAFETY: this is the active task's syscall frame and rsp names its readable user stack.
        let rsp = unsafe { (*frame).rsp };
        let offset = 0x28u64.checked_add((index.checked_sub(4)? as u64).checked_mul(8)?)?;
        uaccess::get_user_u64(rsp.checked_add(offset)?).ok()
    }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = index; None }
}
#[cfg(target_os = "oxide-kernel")]
const CURRENT_PROCESS: u64 = u64::MAX;
#[cfg(target_os = "oxide-kernel")]
const CURRENT_THREAD: u64 = u64::MAX - 1;

#[cfg(target_os = "oxide-kernel")]
fn native_section_object(call: NtCall) -> Option<NtObjectCall> {
    match call.service {
        nt::NtService::CreateSection | nt::NtService::NtCreateSectionEx => {
            let allocation_attributes = stack_argument(crate::nt_section_image::CREATE_SECTION_ALLOCATION_ATTRIBUTES_ARG)?;
            let file = stack_argument(crate::nt_section_image::CREATE_SECTION_FILE_ARG)?;
            // The extended form's eighth and ninth arguments name an array
            // this service never consumes; reading them could only refuse a
            // call whose frame is exactly seven arguments long.
            // A stub stores a ULONG into a frame word with a 32-bit store, so
            // the slot's upper half keeps whatever the frame held before.
            // The value is the low half; refusing the word refused every
            // section a stock loader asks for.
            let allocation_attributes = crate::nt_ulong::ulong(allocation_attributes) as u64;
            if file > u32::MAX as u64 { return None; }
            let mut size = if call.args.a3 == 0 { 0 } else { uaccess::get_user_u64(call.args.a3).ok()? };
            // An image section's extent is the image's own; only a data
            // section over a file inherits the file's size when the caller
            // asks for the whole of it.
            if size == 0 && file != 0 && allocation_attributes as u32 & SEC_IMAGE == 0 {
                let cur = sched::live::current()?;
                let object = cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(file as u32), 0)?;
                size = vfs::generic_fillattr(object.file()?.inode(), &vfs::IDENTITY).size as u64;
            }
            Some(NtObjectCall::CreateSectionNative {
                handle: UserPtr::new(call.args.a0).ok()?, desired_access: call.args.a1 as u32,
                size, protect: call.args.a4 as u32, attributes: call.args.a2,
                allocation_attributes: allocation_attributes as u32, file: file as u32,
            })
        }
        nt::NtService::MapViewOfSection => {
            // Ten declared arguments: the fifth is a commit size and the
            // eighth an inheritance disposition, neither of which reaches a
            // decision here; the sixth, seventh and tenth are read below and
            // the ninth is checked by the caller of this decode.
            let size = stack_argument(crate::nt_memory_args::MAP_VIEW_SIZE_ARG)?;
            let protect = stack_argument(crate::nt_memory_args::MAP_VIEW_PROTECT_ARG)?;
            let protect = crate::nt_ulong::ulong(protect) as u64;
            if call.args.a0 > u32::MAX as u64 || size == 0 { return None; }
            let offset = if call.args.a5 == 0 { 0 } else { uaccess::get_user_u64(call.args.a5).ok()? };
            Some(NtObjectCall::MapViewOfSectionNative {
                section: call.args.a0 as u32, process: call.args.a1,
                base: UserPtr::new(call.args.a2).ok()?, zero_bits: call.args.a3, offset,
                size: UserPtr::new(size).ok()?, protect: protect as u32,
            })
        }
        nt::NtService::NtMapViewOfSectionEx => {
            let parameters = stack_argument(crate::nt_memory_args::MAP_VIEW_EX_PARAMETERS_ARG)?;
            let count = stack_argument(crate::nt_memory_args::MAP_VIEW_EX_COUNT_ARG)?;
            if !map_view_ex_parameters_admitted(parameters, count) { return None; }
            let protect = crate::nt_ulong::ulong(stack_argument(crate::nt_memory_args::MAP_VIEW_EX_PROTECT_ARG)?) as u64;
            // The sixth argument is the allocation type, a ULONG in a frame
            // word: its upper half is the frame's, not the caller's, so the
            // whole word is never the value and refusing it refuses every
            // mapping. Its one refusal is answered before this decode.
            if call.args.a0 > u32::MAX as u64 { return None; }
            let offset = if call.args.a3 == 0 { 0 } else { uaccess::get_user_u64(call.args.a3).ok()? };
            Some(NtObjectCall::MapViewOfSectionNative {
                section: call.args.a0 as u32, process: call.args.a1,
                base: UserPtr::new(call.args.a2).ok()?, zero_bits: 0, offset,
                size: UserPtr::new(call.args.a4).ok()?, protect: protect as u32,
            })
        }
        _ => None,
    }
}
#[cfg(target_os = "oxide-kernel")]
use crate::nt_section_image::SEC_IMAGE;
#[cfg(target_os = "oxide-kernel")]
const MEMORY_BASIC_INFORMATION_CLASS: u32 = 0;
#[cfg(target_os = "oxide-kernel")]
const MEMORY_REGION_INFORMATION_CLASS: u32 = 3;
/// Flags the extended view unmap admits: the transient-boost hint and the
/// placeholder-preserving bit.
#[cfg(target_os = "oxide-kernel")]
const UNMAP_VIEW_EX_FLAGS: u32 = MEM_UNMAP_WITH_TRANSIENT_BOOST | elf_load::nt_memory::MEM_PRESERVE_PLACEHOLDER;
#[cfg(target_os = "oxide-kernel")]
const MEM_UNMAP_WITH_TRANSIENT_BOOST: u32 = 0x0000_0001;
#[cfg(target_os = "oxide-kernel")]
const STATUS_SUCCESS: u64 = 0;
#[cfg(target_os = "oxide-kernel")]
pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
#[cfg(target_os = "oxide-kernel")]
pub(crate) const STATUS_NO_MEMORY: u64 = 0xc000_0017;
#[cfg(target_os = "oxide-kernel")]
pub(crate) const STATUS_CONFLICTING_ADDRESSES: u64 = 0xc000_0018;
#[cfg(target_os = "oxide-kernel")]
const STATUS_MAPPED_ALIGNMENT: u64 = 0xc000_0220;
#[cfg(target_os = "oxide-kernel")]
const STATUS_MEMORY_NOT_ALLOCATED: u64 = 0xc000_00a0;
#[cfg(target_os = "oxide-kernel")]
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
#[cfg(target_os = "oxide-kernel")]
const DELETE_ACCESS: u32 = 0x0001_0000;
const STATUS_HANDLE_NOT_CLOSABLE: u64 = 0xc000_0235;
const STATUS_SUSPEND_COUNT_EXCEEDED: u64 = 0xc000_004a;
#[cfg(target_os = "oxide-kernel")]
const STATUS_NOT_SAME_OBJECT: u64 = 0xc000_01ac;
pub(crate) const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
#[cfg(target_os = "oxide-kernel")]
const EVENT_MODIFY_STATE: u32 = 0x0002;


#[cfg(target_os = "oxide-kernel")]
/// Close one native handle and run every handle-owned cleanup hook. # C: O(N_handles)
pub(crate) fn close_native_handle(table: &sched::nt_object::NtHandleTable, raw: u32) -> u64 {
    // One table decision finds, refuses or removes the entry, so the hooks
    // below always act on the object this close actually removed.
    let object = match table.close_checked(sched::nt_object::NtHandle::from_raw(raw)) {
        Ok((object, _last)) => object,
        Err(sched::nt_object::HandleError::AccessDenied) => return STATUS_HANDLE_NOT_CLOSABLE,
        Err(_) => return STATUS_INVALID_HANDLE,
    };
    // Closing any handle to a console connection detaches the closing
    // process from its console.
    if matches!(object.condrv(), Some(sched::nt_object::condrv::ConDrvObject::Connection)) {
        if let Some(cur) = sched::live::current() { drop(cur.thread_group.detach_nt_console()); }
    }
    STATUS_SUCCESS
}
#[cfg(target_os = "oxide-kernel")]
const STATUS_NOT_MAPPED_DATA: u64 = 0xc000_001d;
#[cfg(target_os = "oxide-kernel")]
const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
#[cfg(target_os = "oxide-kernel")]
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
#[cfg(target_os = "oxide-kernel")]
const STATUS_DEBUGGER_INACTIVE: u64 = 0xc000_0354;
const THREAD_SET_CONTEXT: u32 = 0x0010;
const SECTION_MAX_BYTES: u64 = 1 << 30;
const SECTION_QUERY: u32 = 0x0001;
const THREAD_TERMINATE: u32 = 0x0001;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;
#[cfg(target_os = "oxide-kernel")]
pub(crate) fn wait_deadline(timeout: Option<syscall::UserPtr<i64>>) -> Result<u64, u64> {
    let Some(timeout) = timeout else { return Ok(0); };
    let raw = uaccess::get_user_u64(timeout.as_u64()).map_err(|_| STATUS_INVALID_PARAMETER)? as i64;
    crate::nt_time_common::wait_deadline_ns(raw, timekeeper::monotonic_ns(), timekeeper::realtime_ns())
        .ok_or(STATUS_INVALID_PARAMETER)
}

#[cfg(target_os = "oxide-kernel")]
pub(crate) fn resolve_thread_target(cur: &sched::Task, raw: u64,
    table: &sched::nt_object::NtHandleTable, access: u32) -> Result<alloc::sync::Arc<sched::Task>, u64> {
    if raw == CURRENT_THREAD {
        return sched::registry::lookup(cur.tid).ok_or(STATUS_INVALID_HANDLE);
    }
    if raw > u32::MAX as u64 { return Err(STATUS_INVALID_HANDLE); }
    let handle = sched::nt_object::NtHandle::from_raw(raw as u32);
    let object = table.get_checked(handle, Some(sched::nt_object::NtObjectType::Thread), access).map_err(|error| u64::from(error.status()))?;
    object.task().ok_or(STATUS_INVALID_HANDLE)
}
#[cfg(target_os = "oxide-kernel")]
fn compare_objects(cur: &sched::Task, first: u64, second: u64) -> u64 {
    // Pseudo-handles name the caller's canonical process and thread objects,
    // so every pairing compares identities.
    let resolve = |raw: u64| crate::nt_handle_obj::object(cur, crate::nt_handle_flag_info::server_handle(raw), None, 0);
    let first = match resolve(first) { Ok(object) => object, Err(status) => return status };
    let second = match resolve(second) { Ok(object) => object, Err(status) => return status };
    if alloc::sync::Arc::ptr_eq(&first, &second) { STATUS_SUCCESS } else { STATUS_NOT_SAME_OBJECT }
}
/// Enter the native NT memory adapter from the tagged personality path.
/// Pointer values are copied only after the ABI shape has been validated;
/// subsystem code receives typed values and never sees Windows registers.
/// # C: O(log N_vmas) plus usercopy
#[cfg(target_os = "oxide-kernel")]
pub fn dispatch(call: NtCall) -> u64 {
    let status = dispatch_service(call);
    // One line per distinct service/status pair (`nt_ordinal_report`).
    static PAIRS: crate::nt_ordinal_report::OrdinalReports = crate::nt_ordinal_report::OrdinalReports::new();
    if status_reportable(status, 0) && PAIRS.status_line_owed(call.service as u32, status) {
        let seen = REPORTED_STATUSES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if status_reportable(status, seen) { report_status(call, status); }
    }
    status
}

/// Failing NT results already reported. A refusal that names neither the
/// service nor the status leaves a caller inferring which of four calls in a
/// load sequence answered, which is not inferable from the status alone.
#[cfg(target_os = "oxide-kernel")]
static REPORTED_STATUSES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Reports left before the trace goes quiet. A refusal storm must not become
/// the boot log.
pub(crate) const MAX_REPORTED_STATUSES: u32 = 4096;

/// Whether one answered status is worth a line: the NT status severity field
/// marks an error, and the report budget is not yet spent. A warning or an
/// informational status left a usable result behind and is not a refusal.
/// # C: O(1)
pub(crate) const fn status_reportable(status: u64, already_reported: u32) -> bool {
    status & 0xc000_0000 == 0xc000_0000 && already_reported < MAX_REPORTED_STATUSES
}

/// Name the service that refused and the status it answered with.
/// # C: O(1)
#[cfg(target_os = "oxide-kernel")]
fn report_status(call: NtCall, status: u64) {
    klog::write_raw(b"[WINDOWS-NT-STATUS] service=");
    klog::write_hex_u64(call.service as u32 as u64);
    klog::write_raw(b" status=");
    klog::write_hex_u64(status);
    klog::write_raw(b" a0=");
    klog::write_hex_u64(call.args.a0);
    klog::write_raw(b" a1=");
    klog::write_hex_u64(call.args.a1);
    klog::write_raw(b"\n");
    #[cfg(feature = "debug-ntvm")]
    report_memory_refusal(call);
}

/// The whole of a refused virtual-memory allocation: every argument, the
/// base and size the pointers name, and the return addresses on the caller's
/// stack, so the refusing call names its caller module.
#[cfg(all(target_os = "oxide-kernel", feature = "debug-ntvm"))]
fn report_memory_refusal(call: NtCall) {
    if !matches!(call.service, nt::NtService::AllocateVirtualMemory | nt::NtService::NtAllocateVirtualMemoryEx) { return; }
    let a = call.args;
    klog::write_raw(b"[WINDOWS-NT-VM-REFUSED] ex=");
    klog::write_hex_u64(u64::from(call.service == nt::NtService::NtAllocateVirtualMemoryEx));
    for (name, value) in [(&b" a2="[..], a.a2), (b" a3=", a.a3), (b" a4=", a.a4), (b" a5=", a.a5)] { klog::write_raw(name); klog::write_hex_u64(value); }
    klog::write_raw(b" base=");
    klog::write_hex_u64(uaccess::get_user_u64(a.a1).unwrap_or(u64::MAX));
    let size_ptr = if call.service == nt::NtService::NtAllocateVirtualMemoryEx { a.a2 } else { a.a3 };
    klog::write_raw(b" size=");
    klog::write_hex_u64(uaccess::get_user_u64(size_ptr).unwrap_or(u64::MAX));
    for index in 4..9 { klog::write_raw(b" s"); klog::write_hex_u64(index as u64); klog::write_raw(b"="); klog::write_hex_u64(stack_argument(index).unwrap_or(u64::MAX)); }
    #[cfg(target_arch = "x86_64")]
    {
        let frame = hal_x86_64::current_pt_regs();
        if !frame.is_null() {
            // SAFETY: the active task's syscall frame; rsp names its readable user stack.
            let rsp = unsafe { (*frame).rsp };
            klog::write_raw(b" stack=");
            for word in 0..24u64 { klog::write_hex_u64(uaccess::get_user_u64(rsp + word * 8).unwrap_or(0)); klog::write_raw(b","); }
        }
    }
    klog::write_raw(b"\n");
}

#[cfg(target_os = "oxide-kernel")]
#[inline(never)]
fn dispatch_service(call: NtCall) -> u64 {
    if call.service == nt::NtService::BindCompositor {
        crate::nt_compositor::set_event_handler(crate::nt_window::compositor_event);
        return crate::nt_compositor::bind_service(call.args.a0, call.args.a1, call.args.a2);
    }
    if let Some(result) = crate::nt_native_thread::dispatch(call) { return result; }
    if let Some(result) = crate::nt_native_gdi::dispatch(call) { return result; }
    if let Some(result) = crate::nt_native_loader::dispatch(call) { return result; }
    if let Some(result) = crate::nt_user_callback::sync::unix_dispatch(call) { return result; }
    if call.service == syscall::nt::NtService::NtTestAlert {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        if cur.nt_apc_queue.take_user_alert() { return crate::nt_alert::STATUS_ALERTED; }
        // The return-to-user path observes the owned queue immediately after
        // this success, builds the APC frame, and transfers control to it.
        cur.nt_apc_queue.request_delivery();
        return STATUS_SUCCESS;
    }
    // The information-class services have one owner each; process/thread
    // opens must precede the legacy unsupported-service guards below.
    if let Some(result) = crate::nt_info::dispatch(call) { return result; }
    if let Some(result) = crate::nt_process_handles::dispatch(call) { return result; }
    if let Some(result) = crate::nt_process_memory::dispatch(call) { return result; }
    if call.service == syscall::nt::NtService::WineSyscall { return crate::nt_wine_window::dispatch(call); }
    if call.service == syscall::nt::NtService::WineUnixCall { return crate::nt_wine_unix::dispatch(call); }
    // Registry operations use the native userspace owner before the legacy
    // fail-closed guards below. This keeps the kernel free of registry state.
    if let Some(result) = crate::nt_object_security::dispatch(call) { return result; }
    if let Some(result) = crate::nt_registry::dispatch(call) { return result; }
    if let Some(result) = crate::nt_job::dispatch(call) { return result; }
    if let Some(result) = crate::nt_device_io::dispatch(call) { return result; }
    if let Some(result) = crate::nt_file::dispatch_native(call) { return result; }
    if let Some(result) = crate::nt_directory::dispatch(call) { return result; }
    if let Some(result) = crate::nt_nls::dispatch(call) { return result; }
    if call.service == syscall::nt::NtService::CallbackReturn {
        return crate::nt_user_callback::sync::callback_return(call.args.a0, call.args.a1 as u32, call.args.a2 as u32);
    }
    if call.service == syscall::nt::NtService::NtFlushInstructionCache {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        // x86 instruction and data caches are coherent, so the flush is a
        // successful no-op for every process handle, the caller's or another's.
        return STATUS_SUCCESS;
    }
    if call.service == syscall::nt::NtService::NtFlushProcessWriteBuffers {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        // A sequential fence is the native boundary's cross-thread write publication.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        return STATUS_SUCCESS;
    }
    if call.service == syscall::nt::NtService::NtGetContextThread {
        #[cfg(target_arch = "x86_64")]
        { return crate::nt_thread_context::get(call); }
        #[cfg(not(target_arch = "x86_64"))]
        { return STATUS_NOT_IMPLEMENTED; }
    }
    if call.service == syscall::nt::NtService::NtSetContextThread {
        #[cfg(target_arch = "x86_64")]
        { return crate::nt_thread_context::set(call); }
        #[cfg(not(target_arch = "x86_64"))]
        { return STATUS_NOT_IMPLEMENTED; }
    }
    if let Some(status) = crate::nt_apc_queue::dispatch(call) { return status; }
    if let Some(status) = crate::nt_write_watch::dispatch(call) { return status; }
    if call.service == syscall::nt::NtService::NtYieldExecution {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        let before = (
            cur.nvcsw.load(core::sync::atomic::Ordering::Acquire),
            cur.nivcsw.load(core::sync::atomic::Ordering::Acquire),
        );
        let _ = crate::s024_sched_yield::sys_sched_yield(&SyscallArgs { a0: 0, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 });
        let after = (
            cur.nvcsw.load(core::sync::atomic::Ordering::Acquire),
            cur.nivcsw.load(core::sync::atomic::Ordering::Acquire),
        );
        return crate::nt_yield::status(before, after);
    }
    if call.service == syscall::nt::NtService::NtSetSystemTime {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() || call.args.a0 == 0 || call.args.a1 > u64::MAX - 8 {
            return STATUS_INVALID_PARAMETER;
        }
        if crate::userbuf::validate_user_buf_readable(call.args.a0, 8, 8).is_err() {
            return STATUS_ACCESS_VIOLATION;
        }
        let requested = match uaccess::get_user_u64(call.args.a0) {
            Ok(value) => value, Err(_) => return STATUS_ACCESS_VIOLATION,
        };
        let old = crate::nt_system_time::unix_ns_to_nt_100ns(timekeeper::realtime_ns());
        if call.args.a1 != 0 {
            if crate::userbuf::validate_user_buf_writable(call.args.a1, 8, 8).is_err() {
                return STATUS_ACCESS_VIOLATION;
            }
            if uaccess::put_user_u64(call.args.a1, old).is_err() {
                return STATUS_ACCESS_VIOLATION;
            }
        }
        return crate::nt_system_time::set_status(old, requested);
    }
    if call.service == syscall::nt::NtService::NtImpersonateAnonymousToken {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        return STATUS_NOT_IMPLEMENTED;
    }
    if call.service == syscall::nt::NtService::NtSetInformationObject {
        return crate::nt_object_query::set_information(call.args);
    }
    if call.service == syscall::nt::NtService::NtMakeTemporaryObject {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() || call.args.a0 > u32::MAX as u64 { return STATUS_INVALID_PARAMETER; }
        let table = cur.thread_group.nt_handles();
        let handle = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
        let object = match table.get_checked(handle, None, DELETE_ACCESS) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
        sched::nt_object::make_temporary(&object);
        return STATUS_SUCCESS;
    }
    if call.service == syscall::nt::NtService::NtMakePermanentObject {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() || call.args.a0 > u32::MAX as u64 { return STATUS_INVALID_PARAMETER; }
        let table = cur.thread_group.nt_handles();
        let handle = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
        let Some(object) = table.get(handle, 0) else { return STATUS_INVALID_HANDLE; };
        sched::nt_object::make_permanent(&object);
        return STATUS_SUCCESS;
    }
    if call.service == syscall::nt::NtService::NtNotifyChangeDirectoryFile {
        return crate::nt_directory_notify::dispatch(call);
    }
    if let Some(result) = crate::nt_named_services::dispatch(call) { return result; }
    if call.service == syscall::nt::NtService::NtCreateUserProcess {
        let Some(process_flags) = stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
        let Some(thread_flags) = stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
        let Some(process_parameters) = stack_argument(8) else { return STATUS_INVALID_PARAMETER; };
        let Some(create_info) = stack_argument(9) else { return STATUS_INVALID_PARAMETER; };
        let Some(attribute_list) = stack_argument(10) else { return STATUS_INVALID_PARAMETER; };
        #[cfg(not(target_arch = "x86_64"))]
        let _ = (process_flags, thread_flags);
        #[cfg(target_arch = "x86_64")]
        return crate::nt_process_create::dispatch(call, [process_flags, thread_flags,
            process_parameters, create_info, attribute_list]);
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (process_parameters, create_info, attribute_list);
            return STATUS_NOT_IMPLEMENTED;
        }
    }
    if let Some(result) = crate::nt_power::dispatch(call) { return result; }
    if let Some(result) = crate::nt_debug_object::dispatch(call) { return result; }
    if call.service == syscall::nt::NtService::NtSystemDebugControl {
        // Oxide has no kernel debugger endpoint. Windows reports an inactive
        // debugger for the zero-input probe used by callers; this is distinct
        // from an unimplemented system service and keeps the probe contract
        // honest without fabricating debugger state.
        return STATUS_DEBUGGER_INACTIVE;
    }
    if matches!(call.service, nt::NtService::DeviceIoControlFile | nt::NtService::FsControlFile) {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        return 0xc000_0002;
    }
    if let Some(result) = crate::nt_atom::dispatch(call) { return result; }
    if let Some(result) = crate::nt_duplicate::dispatch(call) { return result; }
    if let Some(result) = crate::nt_timer::dispatch(call) { return result; }
    if let Some(result) = crate::nt_completion::dispatch(call) { return result; }
    if let Some(result) = crate::nt_signal_wait::dispatch(call) { return result; }
    if let Some(result) = crate::nt_sync_query::dispatch(call) { return result; }
    if let Some(result) = crate::nt_token::dispatch(call) { return result; }
    if let Some(result) = crate::nt_unwind::dispatch(call) { return result; }
    if let Some(result) = crate::nt_exception::dispatch(call) { return result; }
    if let Some(result) = crate::nt_time::dispatch(call) { return result; }
    if let Some(result) = crate::nt_security::dispatch(call) { return result; }
    if let Some(result) = crate::nt_time::dispatch(call) { return result; }
    if let Some(result) = crate::nt_object_query::dispatch(call) { return result; }
    if let Some(result) = crate::nt_alert::dispatch(call) { return result; }
    if let Some(result) = crate::nt_keyed_event::dispatch(call) { return result; }
    if let Some(result) = crate::nt_processor::dispatch(call) { return result; }
    if let Some(result) = crate::nt_mapped_files::dispatch(call) { return result; }
    if let Some(result) = crate::nt_timer_resolution::dispatch(call) { return result; }
    if let Some(result) = crate::nt_alpc::dispatch(call) { return result; }
    if let Some(result) = crate::nt_reserve::dispatch(call) { return result; }
    if let Some(result) = crate::nt_mutant::dispatch(call) { return result; }
    if let Some(result) = crate::nt_semaphore::dispatch(call) { return result; }
    if let Ok(file_call) = nt::decode_file(call) {
        return crate::nt_file::dispatch(file_call);
    }
    if let Some(result) = crate::nt_window::dispatch(call) { return result; }
    if let Some(result) = crate::nt_gdi::dispatch(call) { return result; }
    if let Some(result) = crate::nt_vulkan::dispatch(call) { return result; }
    dispatch_remaining(call)
}

// Keep section and memory-operation temporaries off the file-open and
// process-creation stacks. These services run only after native routing.
#[cfg(target_os = "oxide-kernel")]
#[inline(never)]
fn dispatch_remaining(call: NtCall) -> u64 {
    if call.service == nt::NtService::TerminateProcess {
        let (process, status) = match nt::decode_terminate(call) {
            Ok(values) => values,
            Err(_) => return STATUS_INVALID_PARAMETER,
        };
        if process != CURRENT_PROCESS { return STATUS_INVALID_PARAMETER; }
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        crate::wintrace::process_exit(u64::from(cur.tid), process, u64::from(status));
        return crate::nt_process_handles::exit_current_process(cur, status) as u64;
    }
    if call.service == nt::NtService::TerminateThread {
        let Ok(NtObjectCall::TerminateThread { thread, status }) = nt::decode_object(call) else { return STATUS_INVALID_PARAMETER; };
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        let table = cur.thread_group.nt_handles();
        let target = match resolve_thread_target(&cur, thread, &table, THREAD_TERMINATE) {
            Ok(target) => target, Err(error) => return error,
        };
        // Any thread the handle grants THREAD_TERMINATE on, in any process.
        sched::nt_exit::terminate_thread(&target, status as u32);
        if thread == CURRENT_THREAD {
            if crate::nt_native_thread::request_termination(&target, status as u32) { return STATUS_SUCCESS; }
            return crate::s060_exit::sys_exit(&SyscallArgs { a0: status, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0 }) as u64;
        }
        crate::nt_process_handles::kill_other_thread(&target, status as u32);
        return STATUS_SUCCESS;
    }
    if call.service == nt::NtService::NtSuspendThread {
        let Ok(NtObjectCall::SuspendThread { thread, count }) = nt::decode_object(call) else { return STATUS_INVALID_PARAMETER; };
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        let table = cur.thread_group.nt_handles();
        let target = match resolve_thread_target(&cur, thread, &table, THREAD_SUSPEND_RESUME) {
            Ok(target) => target, Err(error) => return error,
        };
        if let Err(status) = crate::nt_thread_lifecycle::suspendable(target.nt_termination.is_complete()) { return status; }
        let previous = match target.nt_suspend() {
            Ok(previous) => previous,
            Err(()) => return STATUS_SUSPEND_COUNT_EXCEEDED,
        };
        if let Some(count) = count {
            if uaccess::put_user_u32(count.as_u64(), previous).is_err() { return STATUS_INVALID_PARAMETER; }
        }
        return STATUS_SUCCESS;
    }
    if matches!(call.service, nt::NtService::NtAlertThread | nt::NtService::NtAlertResumeThread) {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        let resume = call.service == nt::NtService::NtAlertResumeThread;
        let count = if resume { call.args.a1 } else { 0 };
        if count != 0 && crate::userbuf::validate_user_buf_writable(count, 4, 4).is_err() {
            return crate::nt_alert::STATUS_ACCESS_VIOLATION;
        }
        let table = cur.thread_group.nt_handles();
        let target = match resolve_thread_target(&cur, call.args.a0, &table, THREAD_SUSPEND_RESUME) {
            Ok(target) => target, Err(error) => return error,
        };
        let thread = sched::nt_apc::ApcThread::new(target);
        if !resume { thread.alert(); return STATUS_SUCCESS; }
        let previous = thread.alert_resume();
        if count != 0 && uaccess::put_user_u32(count, previous).is_err() {
            return crate::nt_alert::STATUS_ACCESS_VIOLATION;
        }
        return STATUS_SUCCESS;
    }
    if call.service == nt::NtService::NtResumeThread {
        let Ok(NtObjectCall::ResumeThread { thread, count }) = nt::decode_object(call) else { return STATUS_INVALID_PARAMETER; };
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        let table = cur.thread_group.nt_handles();
        let target = match resolve_thread_target(&cur, thread, &table, THREAD_SUSPEND_RESUME) {
            Ok(target) => target, Err(error) => return error,
        };
        let previous = sched::live::nt_suspend::resume_thread(&target);
        if let Some(count) = count {
            if uaccess::put_user_u32(count.as_u64(), previous).is_err() { return STATUS_INVALID_PARAMETER; }
        }
        return STATUS_SUCCESS;
    }
    let map_view_type = if matches!(call.service, nt::NtService::MapViewOfSection | nt::NtService::NtMapViewOfSectionEx) {
        // The allocation type is the ninth argument of the ten-argument form
        // and the sixth of the extended one. A frame word the caller never
        // wrote is not an argument, so an unreadable word reads as zero.
        let extended = call.service == nt::NtService::NtMapViewOfSectionEx;
        let raw = if extended { call.args.a5 }
            else { stack_argument(crate::nt_memory_args::MAP_VIEW_ALLOCATION_TYPE_ARG).unwrap_or(0) };
        if let Some(status) = crate::nt_memory_args::map_view_allocation_type_refusal(raw, extended) { return status; }
        crate::nt_memory_args::allocation_type(raw)
    } else { 0 };
    let map_requirements = if call.service == nt::NtService::NtMapViewOfSectionEx {
        let count = stack_argument(crate::nt_memory_args::MAP_VIEW_EX_COUNT_ARG).unwrap_or(0);
        let parameters = stack_argument(crate::nt_memory_args::MAP_VIEW_EX_PARAMETERS_ARG).unwrap_or(0);
        match crate::nt_memory_args::extended_parameters_user(parameters, count) {
            Ok(requirements) => requirements,
            Err(()) => return STATUS_INVALID_PARAMETER,
        }
    } else { None };
    let replace_placeholder = map_view_type & elf_load::nt_memory::request::MEM_REPLACE_PLACEHOLDER != 0;
    let object_call = if matches!(call.service, nt::NtService::CreateSection | nt::NtService::NtCreateSectionEx | nt::NtService::MapViewOfSection | nt::NtService::NtMapViewOfSectionEx) {
        native_section_object(call)
    } else { nt::decode_object(call).ok() };
    if let Some(object_call) = object_call {
        let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
        // Object services are the NT personality's; a Linux task has no
        // handle table to name them through.
        if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
        let table = cur.thread_group.nt_handles();
        return match object_call {
            NtObjectCall::CompareObjects { first, second } => compare_objects(&cur, first, second),
            NtObjectCall::QueueApc { thread, routine, argument1, argument2, argument3, flags } => {
                let target = match resolve_thread_target(&cur, thread, &table, THREAD_SET_CONTEXT) {
                    Ok(target) => target, Err(status) => return status,
                };
                if routine == 0 { return STATUS_INVALID_PARAMETER; }
                let apc = sched::nt_apc::Apc { routine, argument1, argument2, argument3, flags };
                if !sched::nt_apc::ApcThread::new(target).queue(apc) { return STATUS_NO_MEMORY; }
                STATUS_SUCCESS
            }
            NtObjectCall::CreateEvent { handle, desired_access, attributes, event_type, initial_state } => {
                // The handle is cleared before the type is checked; the
                // decoder reads the initial state as its one BOOLEAN byte.
                if let Err(status) = crate::nt_named_object::clear_handle(handle.as_u64()) { return status; }
                if event_type > 1 { return STATUS_INVALID_PARAMETER; }
                // Native EVENT_TYPE 0 is NotificationEvent (manual reset),
                // while 1 is SynchronizationEvent (auto reset).
                crate::nt_named_object::create(&table, attributes, handle.as_u64(), table.new_event(event_type == 0, initial_state != 0), desired_access)
            }
            NtObjectCall::Close { handle } => {
                close_native_handle(&table, handle)
            }
            NtObjectCall::SetEvent { handle, previous } => {
                let native = sched::nt_object::NtHandle::from_raw(handle);
                let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::Event), EVENT_MODIFY_STATE) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
                let Some(event) = object.event() else { return STATUS_INVALID_HANDLE; };
                let old = event.set();
                if let Some(previous) = previous { if uaccess::put_user_u32(previous.as_u64(), old as u32).is_err() { return STATUS_INVALID_PARAMETER; } }
                STATUS_SUCCESS
            }
            NtObjectCall::ResetEvent { handle, previous } => {
                let native = sched::nt_object::NtHandle::from_raw(handle);
                let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::Event), EVENT_MODIFY_STATE) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
                let Some(event) = object.event() else { return STATUS_INVALID_HANDLE; };
                let old = event.reset();
                if let Some(previous) = previous { if uaccess::put_user_u32(previous.as_u64(), old as u32).is_err() { return STATUS_INVALID_PARAMETER; } }
                STATUS_SUCCESS
            }
            NtObjectCall::PulseEvent { handle, previous } => {
                let native = sched::nt_object::NtHandle::from_raw(handle);
                let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::Event), EVENT_MODIFY_STATE) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
                let Some(event) = object.event() else { return STATUS_INVALID_HANDLE; };
                let old = event.pulse();
                if let Some(previous) = previous { if uaccess::put_user_u32(previous.as_u64(), old as u32).is_err() { return STATUS_INVALID_PARAMETER; } }
                STATUS_SUCCESS
            }
            NtObjectCall::WaitEvent { handle, alertable, timeout } => {
                let objects = match crate::nt_wait::resolve(&cur, &[handle]) { Ok(objects) => objects, Err(status) => return status };
                crate::nt_wait::wait(&cur, objects, sched::nt_object::SelectOp::Any, crate::nt_wait_handles::alertable(alertable as u64), timeout)
            }
            NtObjectCall::WaitMultiple { count, handles, wait_type, alertable, timeout } => {
                if let Some(status) = crate::nt_wait_handles::count_status(count) { return status; }
                let raws = match crate::nt_wait::read_handles(handles.as_u64(), count) { Ok(raws) => raws, Err(status) => return status };
                if raws.iter().any(|&raw| crate::nt_wait_handles::is_pseudo_handle(raw as u64)) { return crate::nt_wait_handles::STATUS_INVALID_HANDLE; }
                let objects = match crate::nt_wait::resolve(&cur, &raws) { Ok(objects) => objects, Err(status) => return status };
                crate::nt_wait::wait(&cur, objects, crate::nt_wait_handles::select_op(wait_type), crate::nt_wait_handles::alertable(alertable as u64), timeout)
            }
            NtObjectCall::WaitMultiple32 { count, handles, wait_type, alertable, timeout } => {
                if let Some(status) = crate::nt_wait_handles::count_status(count) { return status; }
                let raws = match crate::nt_wait::read_handles32(handles.as_u64(), count) { Ok(raws) => raws, Err(status) => return status };
                if raws.iter().any(|&raw| crate::nt_wait_handles::is_pseudo_handle(raw as u64)) { return crate::nt_wait_handles::STATUS_INVALID_HANDLE; }
                let objects = match crate::nt_wait::resolve(&cur, &raws) { Ok(objects) => objects, Err(status) => return status };
                crate::nt_wait::wait(&cur, objects, crate::nt_wait_handles::select_op(wait_type), crate::nt_wait_handles::alertable(alertable as u64), timeout)
            }
            NtObjectCall::CreateSection { handle, desired_access, size, protect, attributes, allocation_attributes, file }
            | NtObjectCall::CreateSectionNative { handle, desired_access, size, protect, attributes, allocation_attributes, file } => {
                // The handle is cleared, then the file rights the protection
                // needs are decided, before the object server is reached.
                if let Err(status) = crate::nt_named_object::clear_handle(handle.as_u64()) { return status; }
                let file_access = match crate::nt_section_share::file_access(protect, allocation_attributes) { Ok(access) => access, Err(status) => return status };
                if !crate::nt_section_image::attributes_admitted(allocation_attributes) { return STATUS_INVALID_PARAMETER; }
                if crate::nt_section_image::image_needs_file(allocation_attributes, file) { return crate::nt_section_image::STATUS_INVALID_FILE_FOR_SECTION; }
                if size > SECTION_MAX_BYTES || (size == 0 && file == 0) { return STATUS_INVALID_PARAMETER; }
                let page = hal::PAGE_SIZE_BYTES as u64;
                let Ok(protection) = elf_load::nt_memory::windows_protection(protect) else { return STATUS_INVALID_PARAMETER; };
                let object = if allocation_attributes & SEC_IMAGE != 0 {
                    match crate::nt_image_section::create(&table, file, file_access, size, allocation_attributes, cur.thread_group.nt_unixlib_search().as_deref()) {
                        Ok(object) => object,
                        Err(status) => return status,
                    }
                } else if file == 0 {
                    let Some(size) = size.checked_add(page - 1).map(|v| v & !(page - 1)) else { return STATUS_INVALID_PARAMETER; };
                    let Some(memory) = crate::nt_section_memory::alloc(size as usize) else { return STATUS_NO_MEMORY; };
                    let Some(object) = table.new_section_with_protection(size as usize, 0, protection, memory) else { return STATUS_NO_MEMORY; };
                    object
                } else {
                    match crate::nt_section_file::data_section(&table, file, file_access, 0, size, protection) { Ok(object) => object, Err(status) => return status }
                };
                crate::nt_named_object::create(&table, attributes, handle.as_u64(), object, desired_access)
            }
            NtObjectCall::MapViewOfSection { section, process, base, zero_bits, offset, size, protect }
            | NtObjectCall::MapViewOfSectionNative { section, process, base, zero_bits, offset, size, protect } => {
                // A view replacing a placeholder needs only page alignment.
                let offset_admitted = if replace_placeholder { offset & (hal::PAGE_SIZE_BYTES - 1) == 0 } else { elf_load::nt_memory::section_offset_admitted(offset) };
                if !offset_admitted { return crate::nt_memory_args::STATUS_MAPPED_ALIGNMENT; }
                if zero_bits > 21 && zero_bits < 32 { return STATUS_INVALID_PARAMETER; }
                // The view is placed in the process the handle names (`process_memory`).
                let space = match crate::nt_process_handles::process_memory(process, &cur, crate::nt_process_policy::memory_service_access(false)) { Ok(space) => space, Err(status) => return status };
                let mm = space.mm.clone();
                let required_access = match crate::nt_section_image::map_view_access(protect) {
                    Ok(access) => access,
                    Err(status) => return status,
                };
                let Ok(page_protection) = elf_load::nt_memory::PageProtection::from_word(protect) else { return STATUS_INVALID_PARAMETER; };
                let protection = page_protection.prot;
                let native = sched::nt_object::NtHandle::from_raw(section);
                let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::Section), required_access) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
                let Some(section) = object.section() else { return STATUS_INVALID_HANDLE; };
                // A write-copy view writes only its own copies: it needs read access.
                let access = if page_protection.write_copy() { protection.difference(vmm::VmaProt::WRITE) } else { protection };
                if elf_load::nt_memory::section_view_protection(section.protection(), access).is_err() { return STATUS_INVALID_PARAMETER; }
                if offset >= section.size() as u64 { return STATUS_INVALID_PARAMETER; }
                let requested = match uaccess::get_user_u64(base.as_u64()) { Ok(0) => None, Ok(raw) => hal::UserVirtAddr::new(raw), Err(_) => return STATUS_INVALID_PARAMETER };
                if let Some((lowest, highest, alignment)) = map_requirements {
                    if crate::nt_memory_args::address_requirements_base_refused(requested.map_or(0, |address| address.as_u64()), lowest, highest, alignment) {
                        return STATUS_INVALID_PARAMETER;
                    }
                }
                // An image view is laid out section by section, so it owns the
                // whole image extent and cannot start part-way into it.
                if let Some(image) = section.image() {
                    if offset != 0 { return STATUS_INVALID_PARAMETER; }
                    let (mapped, len, status) = match crate::nt_image_section::map_view(&mm, &image, section.image_pages(), requested, section.view_file(), section.file(), protection.contains(vmm::VmaProt::EXEC)) {
                        Ok(view) => view,
                        Err(status) => return status,
                    };
                    if uaccess::put_user_u64(base.as_u64(), mapped.as_u64()).is_err()
                        || uaccess::put_user_u64(size.as_u64(), len as u64).is_err() {
                        let _ = pmm::user_as::munmap_in(&mm, mapped, len);
                        return STATUS_INVALID_PARAMETER;
                    }
                    if let Some(task) = space.event_task(&cur) { crate::nt_debug_object::image_mapped(&task, &mm, mapped.as_u64(), section.file()); }
                    return status;
                }
                let base_mask = if replace_placeholder { hal::PAGE_SIZE_BYTES - 1 } else { elf_load::nt_memory::ALLOCATION_GRANULARITY - 1 };
                if requested.map(|address| address.as_u64() & base_mask != 0).unwrap_or(false) { return STATUS_MAPPED_ALIGNMENT; }
                if let Some(address) = requested {
                    let valid = if zero_bits == 0 { true }
                        else if zero_bits < 32 { address.as_u64() >> (32 - zero_bits) == 0 }
                        else { address.as_u64() & !zero_bits == 0 };
                    if !valid { return STATUS_INVALID_PARAMETER; }
                }
                let requested_size = match uaccess::get_user_u64(size.as_u64()) { Ok(raw) => raw, Err(_) => return STATUS_INVALID_PARAMETER };
                let requested_size = match crate::nt_section_image::data_view_size(requested_size, section.size() as u64, offset) {
                    Ok(size) => size,
                    Err(status) => return status,
                };
                // A view base the kernel chooses sits on the allocation
                // granularity, like every other region it places.
                let placement = match requested {
                    Some(address) if replace_placeholder => {
                        if let Err(refusal) = elf_load::nt_memory::placeholder::check_replace(&mm, address, requested_size as usize) {
                            return crate::nt_memory_args::allocation_refusal_status(refusal);
                        }
                        vmm::MmapPlacement::ReplacePlaceholder(address)
                    }
                    Some(address) => vmm::MmapPlacement::FixedNoReplace(address),
                    None if replace_placeholder => return STATUS_INVALID_PARAMETER,
                    None => {
                        if let Some((lowest, highest, alignment)) = map_requirements {
                            let alignment = if alignment == 0 { elf_load::nt_memory::ALLOCATION_GRANULARITY } else { alignment };
                            let lowest = lowest.max(elf_load::nt_memory::request::LOWEST_USER_ADDRESS);
                            let highest = if highest == 0 {
                                hal::USER_VA_END
                            } else {
                                highest.checked_add(1).unwrap_or(hal::USER_VA_END).min(hal::USER_VA_END)
                            };
                            let Some(slot) = elf_load::nt_memory::free_slot(&mm, requested_size, lowest, highest, alignment, false) else {
                                return STATUS_NO_MEMORY;
                            };
                            let Some(slot) = hal::UserVirtAddr::new(slot) else { return STATUS_NO_MEMORY; };
                            vmm::MmapPlacement::FixedNoReplace(slot)
                        } else {
                            vmm::MmapPlacement::AdvisoryAligned { hint: None, align: elf_load::nt_memory::ALLOCATION_GRANULARITY }
                        }
                    }
                };
                let placeholder = if replace_placeholder { elf_load::nt_memory::placeholder::VIEW_PLACEHOLDER } else { vmm::VmaFlags::empty() };
                let Some(source) = crate::nt_section_memory::view_source(&section, offset, page_protection.write_copy()) else { return STATUS_INVALID_PARAMETER; };
                let (backing, sharing) = match source {
                    crate::nt_section_memory::ViewSource::File(file, sharing) => match crate::mmap_file::InodeFileBacking::new(file, alloc::vec::Vec::new()) {
                        Ok(backing) => (vmm::VmaBacking::File { backing, off: offset }, sharing),
                        Err(e) => return crate::nt_file_policy::status_from_errno(crate::namei_common::errno_from_vfs(e)), },
                    crate::nt_section_memory::ViewSource::Mapped(backing, sharing) => (backing, sharing),
                };
                // A view retains the section's mapping share claim (its file).
                let mapped = match mm.mmap_with_may_at_file(placement, requested_size as usize, protection, protection,
                    sharing | vmm::VmaFlags::NT_SECTION_VIEW | placeholder, backing, section.view_file()) {
                    Ok(mapped) => mapped,
                    Err(vmm::MmapError::Exists) => return STATUS_CONFLICTING_ADDRESSES,
                    Err(vmm::MmapError::Vmm(_)) => return STATUS_NO_MEMORY,
                };
                if !mm.set_mapping_origin(mapped, page_protection.recorded()) {
                    let _ = elf_load::nt_unmap::unmap_range(&mm, mapped, requested_size as usize);
                    return STATUS_NO_MEMORY;
                }
                if uaccess::put_user_u64(base.as_u64(), mapped.as_u64()).is_err()
                    || uaccess::put_user_u64(size.as_u64(), requested_size).is_err() {
                    let _ = elf_load::nt_unmap::unmap_range(&mm, mapped, requested_size as usize);
                    return STATUS_INVALID_PARAMETER;
                }
                STATUS_SUCCESS
            }
            NtObjectCall::UnmapViewOfSection { process, base } => {
                let space = match crate::nt_process_handles::process_memory(process, &cur, crate::nt_process_policy::memory_service_access(false)) { Ok(space) => space, Err(status) => return status };
                let mm = space.mm.clone();
                let Some(base) = hal::UserVirtAddr::new(base) else { return STATUS_INVALID_PARAMETER; };
                let Some(vma) = mm.find_vma(base) else { return STATUS_MEMORY_NOT_ALLOCATED; };
                if !vma.flags.contains(vmm::VmaFlags::NT_SECTION_VIEW) || vma.mapping_origin.is_none() { return STATUS_MEMORY_NOT_ALLOCATED; }
                let Ok((start, len)) = mm.mapping_origin_extent(vma.mapping_origin.unwrap()) else { return STATUS_MEMORY_NOT_ALLOCATED; };
                let image = vma.flags.contains(vmm::VmaFlags::NT_IMAGE_VIEW);
                if elf_load::nt_unmap::unmap_range(&mm, start, len).is_err() { return STATUS_MEMORY_NOT_ALLOCATED; }
                // The extent no longer holds PE text; a record left behind
                // would keep answering for whatever maps here next.
                elf_load::pe_modules::unregister(mm.root_pa(), start.as_u64());
                if image { if let Some(task) = space.event_task(&cur) { crate::nt_debug_object::report(&task, sched::nt_object::DebugData::UnloadDll { base: start.as_u64() }); } }
                STATUS_SUCCESS
            }
            NtObjectCall::UnmapViewOfSectionEx { process, base, flags } => {
                if flags & !UNMAP_VIEW_EX_FLAGS != 0 { return STATUS_INVALID_PARAMETER; }
                let preserve = flags & elf_load::nt_memory::MEM_PRESERVE_PLACEHOLDER != 0;
                let space = match crate::nt_process_handles::process_memory(process, &cur, crate::nt_process_policy::memory_service_access(false)) { Ok(space) => space, Err(status) => return status };
                let mm = space.mm.clone();
                let Some(base) = hal::UserVirtAddr::new(base) else { return STATUS_INVALID_PARAMETER; };
                let Some(vma) = mm.find_vma(base) else { return STATUS_MEMORY_NOT_ALLOCATED; };
                if !vma.flags.contains(vmm::VmaFlags::NT_SECTION_VIEW) || vma.mapping_origin.is_none() { return STATUS_MEMORY_NOT_ALLOCATED; }
                let Ok((start, len)) = mm.mapping_origin_extent(vma.mapping_origin.unwrap()) else { return STATUS_MEMORY_NOT_ALLOCATED; };
                if preserve && !elf_load::nt_memory::placeholder::view_preservable(vma.flags) { return STATUS_CONFLICTING_ADDRESSES; }
                let image = vma.flags.contains(vmm::VmaFlags::NT_IMAGE_VIEW);
                if elf_load::nt_unmap::unmap_range(&mm, start, len).is_err() { return STATUS_MEMORY_NOT_ALLOCATED; }
                if preserve && elf_load::nt_memory::placeholder::restore_free(&mm, start, len).is_err() { return STATUS_NO_MEMORY; }
                // The extent no longer holds PE text; a record left behind
                // would keep answering for whatever maps here next.
                elf_load::pe_modules::unregister(mm.root_pa(), start.as_u64());
                if image { if let Some(task) = space.event_task(&cur) { crate::nt_debug_object::report(&task, sched::nt_object::DebugData::UnloadDll { base: start.as_u64() }); } }
                STATUS_SUCCESS
            }
            NtObjectCall::QuerySection { section, class, info, length, return_length } => {
                // The class and the buffer length are answered before the
                // buffer pointer and before the handle, so a probe of the
                // classes this type answers for cannot depend on either.
                let bytes = match crate::nt_section_image::query_class_bytes(class, length) {
                    Ok(bytes) => bytes,
                    Err(status) => return status,
                };
                if info.as_u64() == 0 { return STATUS_ACCESS_VIOLATION; }
                let native = sched::nt_object::NtHandle::from_raw(section);
                let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::Section), SECTION_QUERY) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
                let Some(section) = object.section() else { return STATUS_INVALID_HANDLE; };
                let image = section.image();
                if class == crate::nt_section_image::SECTION_IMAGE_INFORMATION && image.is_none() {
                    return crate::nt_section_image::STATUS_SECTION_NOT_IMAGE;
                }
                if class == crate::nt_section_image::SECTION_IMAGE_INFORMATION {
                    // A query answers for the section, not for one process's
                    // view of it, so the transfer address names the image's own
                    // base. A view placed elsewhere learns that from the status
                    // its map returned.
                    let record = image.expect("an image class is refused for a data section").information.encode();
                    if uaccess::copy_to_user(info.as_u64(), &record).is_err() { return STATUS_INVALID_PARAMETER; }
                } else if uaccess::put_user_u64(info.as_u64(), 0).is_err()
                    || uaccess::put_user_u32(info.as_u64() + 8, section.flags()).is_err()
                    || uaccess::put_user_u64(info.as_u64() + 16, section.size() as u64).is_err() {
                    return STATUS_INVALID_PARAMETER;
                }
                if let Some(return_length) = return_length {
                    if uaccess::put_user_u64(return_length.as_u64(), bytes as u64).is_err() {
                        return STATUS_INVALID_PARAMETER;
                    }
                }
                STATUS_SUCCESS
            }
            NtObjectCall::TerminateThread { .. } => STATUS_INVALID_PARAMETER,
            NtObjectCall::OpenProcess { .. } | NtObjectCall::OpenThread { .. } => STATUS_INVALID_PARAMETER,
            NtObjectCall::DuplicateObject { .. } | NtObjectCall::DuplicateToken { .. } => STATUS_INVALID_PARAMETER,
            NtObjectCall::CreateIoCompletion { .. } | NtObjectCall::SetIoCompletion { .. } | NtObjectCall::RemoveIoCompletion { .. } | NtObjectCall::SignalAndWait { .. } => STATUS_INVALID_PARAMETER,
            NtObjectCall::OpenProcessToken { .. } | NtObjectCall::OpenThreadToken { .. } | NtObjectCall::QueryToken { .. } => STATUS_INVALID_PARAMETER,
            // Every argument past the sixth is a frame word (`nt_thread_create`).
            NtObjectCall::CreateThreadEx { .. } => crate::nt_thread_create::create(&cur, table, call.args),
            // Timer state and publication are owned by nt_timer; this arm
            // only keeps the object decoder exhaustive before that adapter's
            // typed dispatch is reached.
            NtObjectCall::CreateTimer { .. } | NtObjectCall::SetTimer { .. } | NtObjectCall::CancelTimer { .. } =>
                crate::nt_timer::dispatch(call).unwrap_or(STATUS_INVALID_PARAMETER),
            NtObjectCall::CreateSemaphore { .. } | NtObjectCall::ReleaseSemaphore { .. }
            | NtObjectCall::CreateMutant { .. } | NtObjectCall::ReleaseMutant { .. }
            | NtObjectCall::QueryMutant { .. } | NtObjectCall::QueryObject { .. }
            | NtObjectCall::QuerySecurity { .. } | NtObjectCall::SetSecurity { .. }
            | NtObjectCall::ResumeThread { .. } | NtObjectCall::SuspendThread { .. } => STATUS_INVALID_PARAMETER,
        };
    }
    let allocate_requirements = if call.service == nt::NtService::NtAllocateVirtualMemoryEx {
        // Seven declared arguments: the array is the sixth and its count the
        // seventh. The count is a ULONG in a frame word, so the word's upper
        // half is the frame's; a caller passing no extended parameters at all
        // passes a zero count beside a pointer that names nothing.
        let count = stack_argument(crate::nt_memory_args::ALLOCATE_EX_COUNT_ARG).unwrap_or(0);
        let requirements = match crate::nt_memory_args::extended_parameters_user(call.args.a5, count) {
            Ok(requirements) => requirements,
            Err(()) => return STATUS_INVALID_PARAMETER,
        };
        requirements
    } else { None };
    let extended = call.service == nt::NtService::NtAllocateVirtualMemoryEx;
    if call.service == nt::NtService::ProtectVirtualMemory {
        if let Some(status) = crate::nt_memory_args::protect_old_protect_refusal(call.args.a4) { return status; }
    }
    let call = match nt::decode_memory(call) {
        Ok(call) => call,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    let process = match &call {
        NtMemoryCall::Allocate { process, .. } | NtMemoryCall::Free { process, .. }
        | NtMemoryCall::Protect { process, .. } | NtMemoryCall::Query { process, .. }
        | NtMemoryCall::Flush { process, .. } | NtMemoryCall::Lock { process, .. }
        | NtMemoryCall::Unlock { process, .. } => *process,
    };
    let required_access = crate::nt_process_policy::memory_service_access(matches!(call, NtMemoryCall::Query { .. }));
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    // Every service acts on the address space the handle names, the
    // caller's or another process's, through the same owner below.
    let space = match crate::nt_process_handles::process_memory(process, &cur, required_access) { Ok(space) => space, Err(status) => return status };
    let mm = space.mm;
    match call {
        NtMemoryCall::Allocate { base, size, zero_bits, allocation_type, protect, .. } => {
            let (base_ptr, size_ptr) = (base.as_u64(), size.as_u64());
            let Ok(requested_base) = uaccess::get_user_u64(base_ptr) else { return STATUS_INVALID_PARAMETER; };
            let Ok(requested_size) = uaccess::get_user_u64(size_ptr) else { return STATUS_INVALID_PARAMETER; };
            let request = match elf_load::nt_memory::request::admit(zero_bits, requested_base, requested_size, allocation_type, protect, extended) {
                Ok(request) => request,
                Err(refusal) => return crate::nt_memory_args::admission_refusal_status(refusal),
            };
            if let Some((lowest, highest, alignment)) = allocate_requirements {
                if crate::nt_memory_args::address_requirements_base_refused(requested_base, lowest, highest, alignment) {
                    return STATUS_INVALID_PARAMETER;
                }
            }
            let request = if let Some((lowest, highest, alignment)) = allocate_requirements {
                match request.op {
                    elf_load::nt_memory::request::AllocOp::Region { base: None, .. } =>
                        elf_load::nt_memory::request::with_address_requirements(request, lowest, highest,
                            if alignment == 0 { crate::nt_memory_args::ALLOCATION_GRANULARITY } else { alignment }),
                    // Address requirements select a placement window for a
                    // new allocation; the native contract refuses a caller-
                    // supplied base instead of treating it as another window.
                    elf_load::nt_memory::request::AllocOp::Region { base: Some(_), .. } => request,
                    _ => return STATUS_INVALID_PARAMETER,
                }
            } else { request };
            let resetting = matches!(request.op, elf_load::nt_memory::request::AllocOp::Reset { .. });
            let protection = if resetting { elf_load::nt_memory::PageProtection::from_prot(vmm::VmaProt::empty()) } else {
                match elf_load::nt_memory::PageProtection::from_word(protect) { Ok(protection) => protection, Err(_) => return crate::nt_section_share::STATUS_INVALID_PAGE_PROTECTION }
            };
            let allocation = match elf_load::nt_memory::allocate_virtual(&mm, request, protection) {
                Ok(allocation) => allocation,
                Err(refusal) => return crate::nt_memory_args::allocation_refusal_status(refusal),
            };
            if uaccess::put_user_u64(base_ptr, allocation.base.as_u64()).is_err()
                || uaccess::put_user_u64(size_ptr, allocation.size as u64).is_err() {
                // Only a region this call created is undone; a commit or reset
                // changed pages of a region the caller already owned.
                if matches!(request.op, elf_load::nt_memory::request::AllocOp::Region { .. }) { let _ = elf_load::nt_memory::free(&mm, allocation); }
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        NtMemoryCall::Free { base, size, free_type, .. } => {
            let (base_ptr, size_ptr) = (base.as_u64(), size.as_u64());
            let Ok(addr) = uaccess::get_user_u64(base_ptr) else { return STATUS_INVALID_PARAMETER; };
            let Ok(requested) = uaccess::get_user_u64(size_ptr) else { return STATUS_INVALID_PARAMETER; };
            match elf_load::nt_memory::free_virtual(&mm, addr, requested, free_type) {
                Ok((base, size)) => {
                    if uaccess::put_user_u64(base_ptr, base.as_u64()).is_err() || uaccess::put_user_u64(size_ptr, size as u64).is_err() { return STATUS_INVALID_PARAMETER; }
                    STATUS_SUCCESS
                }
                Err(refusal) => crate::nt_memory_args::free_refusal_status(refusal),
            }
        }
        NtMemoryCall::Protect { base, size, protect, old_protect, .. } => {
            let base_ptr = base.as_u64();
            let size_ptr = size.as_u64();
            let requested_base = match uaccess::get_user_u64(base_ptr) { Ok(base) => base, Err(_) => return STATUS_INVALID_PARAMETER };
            let requested_size = match uaccess::get_user_u64(size_ptr) { Ok(size) => size, Err(_) => return STATUS_INVALID_PARAMETER };
            let (base, size) = match elf_load::nt_memory::normalize_protection_range(requested_base, requested_size) {
                Ok(range) => range,
                Err(_) => return STATUS_INVALID_PARAMETER,
            };
            let refused = |status: u64| {
                // A refused change still reports no access as the old protection.
                let _ = uaccess::put_user_u32(old_protect.as_u64(), elf_load::nt_memory::windows_protection_word(vmm::VmaProt::empty()));
                status
            };
            let protection = match elf_load::nt_memory::PageProtection::from_word(protect) {
                Ok(protection) => protection,
                Err(_) => return refused(crate::nt_section_share::STATUS_INVALID_PAGE_PROTECTION),
            };
            let old = match elf_load::nt_memory::protect_virtual(&mm, base, size, protection) {
                Ok(old) => old,
                Err(refusal) => return refused(crate::nt_memory_args::protect_refusal_status(refusal)),
            };
            if uaccess::put_user_u64(base_ptr, base.as_u64()).is_err()
                || uaccess::put_user_u64(size_ptr, size as u64).is_err()
                || uaccess::put_user_u32(old_protect.as_u64(), old).is_err() { return STATUS_INVALID_PARAMETER; }
            STATUS_SUCCESS
        }
        NtMemoryCall::Query { process, address, info_class, info, info_size, return_length } => {
            if let Some(status) = crate::nt_wine_memory::dispatch(
                process, address, info_class, info.as_u64(), info_size,
                return_length.map(|pointer| pointer.as_u64()),
            ) { return status; }
            if info_class == MEMORY_MAPPED_FILENAME_INFORMATION {
                return query_mapped_filename(&mm, address, info.as_u64(), info_size,
                    return_length.map(|pointer| pointer.as_u64()));
            }
            if info_class == MEMORY_REGION_INFORMATION_CLASS {
                if info_size < 24 { return STATUS_INFO_LENGTH_MISMATCH; }
                let address = match hal::UserVirtAddr::new(address) { Some(address) => address, None => return STATUS_INVALID_PARAMETER };
                let memory = match elf_load::nt_memory::query(&mm, address) {
                    Ok(memory) => memory,
                    Err(_) => return STATUS_INVALID_PARAMETER,
                };
                let bytes = elf_load::nt_memory::encode_region_information(&memory);
                let copy = (info_size as usize).min(bytes.len());
                if uaccess::copy_to_user(info.as_u64(), &bytes[..copy]).is_err() { return STATUS_INVALID_PARAMETER; }
                if let Some(return_length) = return_length {
                    if uaccess::put_user_u64(return_length.as_u64(), bytes.len() as u64).is_err() { return STATUS_INVALID_PARAMETER; }
                }
                return STATUS_SUCCESS;
            }
            if info_class != MEMORY_BASIC_INFORMATION_CLASS { return STATUS_INVALID_PARAMETER; }
            if info_size < elf_load::nt_memory::BASIC_MEMORY_INFORMATION_BYTES as u64 { return STATUS_INFO_LENGTH_MISMATCH; }
            let address = match hal::UserVirtAddr::new(address) { Some(address) => address, None => return STATUS_INVALID_PARAMETER };
            let memory = match elf_load::nt_memory::query(&mm, address) {
                Ok(memory) => memory,
                Err(elf_load::nt_memory::NtStatus::NotMapped) => match elf_load::nt_memory::query_free(&mm, address) {
                    Ok(memory) => memory,
                    Err(_) => return STATUS_INVALID_PARAMETER,
                },
                Err(_) => return STATUS_INVALID_PARAMETER,
            };
            let bytes = elf_load::nt_memory::encode_basic_information(&memory);
            if uaccess::copy_to_user(info.as_u64(), &bytes).is_err() { return STATUS_INVALID_PARAMETER; }
            if let Some(return_length) = return_length {
                if uaccess::put_user_u64(return_length.as_u64(), elf_load::nt_memory::BASIC_MEMORY_INFORMATION_BYTES as u64).is_err() { return STATUS_INVALID_PARAMETER; }
            }
            STATUS_SUCCESS
        }
        NtMemoryCall::Flush { address, size, io, .. } => {
            let address_value = match uaccess::get_user_u64(address.as_u64()) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
            let size_value = match uaccess::get_user_u64(size.as_u64()) { Ok(value) => value, Err(_) => return STATUS_INVALID_PARAMETER };
            let (flushed_address, flushed_size) = match mm.flush_virtual_range(address_value, size_value) {
                Ok(range) => range,
                Err(vmm::Error::Io) => return STATUS_NOT_MAPPED_DATA,
                Err(_) => return STATUS_INVALID_PARAMETER,
            };
            if uaccess::put_user_u64(address.as_u64(), flushed_address).is_err()
                || uaccess::put_user_u64(size.as_u64(), flushed_size).is_err() { return STATUS_INVALID_PARAMETER; }
            let _ = io;
            STATUS_SUCCESS
        }
        NtMemoryCall::Lock { address, size, unknown: _, .. } => crate::nt_memory_lock::dispatch(&mm, address, size),
        NtMemoryCall::Unlock { address, size, unknown: _, .. } => crate::nt_memory_lock::unlock(&mm, address, size),
    }
}

/// Write the native `MEMORY_MAPPED_FILENAME_INFORMATION` record for an image
/// VMA. The current address space keeps the executable's dentry-of-record as
/// its image name; it is the stable name available even when the image view
/// itself is backed by kernel-owned PE bytes. # C: O(path)
#[cfg(target_os = "oxide-kernel")]
fn query_mapped_filename(mm: &alloc::sync::Arc<vmm::AddressSpace>, address: u64, info: u64,
    info_size: u64, return_length: Option<u64>) -> u64 {
    let Some(address) = hal::UserVirtAddr::new(address) else { return STATUS_INVALID_PARAMETER; };
    let Some(vma) = mm.find_vma(address) else { return crate::nt_mapped_files::STATUS_INVALID_ADDRESS; };
    if !vma.flags.contains(vmm::VmaFlags::NT_IMAGE_VIEW) { return crate::nt_mapped_files::STATUS_INVALID_ADDRESS; }
    let Some(path) = mm.exe_path() else { return STATUS_INVALID_PARAMETER; };
    let text = mapped_filename_text(&path);
    let length = text.len().saturating_sub(2);
    let required = UNICODE_STRING_BYTES.saturating_add(text.len() as u64);
    if let Some(return_length) = return_length {
        if uaccess::put_user_u64(return_length, required).is_err() { return STATUS_INVALID_PARAMETER; }
    }
    if info_size < UNICODE_STRING_BYTES { return STATUS_INFO_LENGTH_MISMATCH; }
    if info == 0 { return STATUS_ACCESS_VIOLATION; }
    if info_size < required { return STATUS_BUFFER_OVERFLOW; }
    if length > u16::MAX as usize { return STATUS_BUFFER_OVERFLOW; }
    let mut header = [0u8; UNICODE_STRING_BYTES as usize];
    header[..2].copy_from_slice(&(length as u16).to_le_bytes());
    header[2..4].copy_from_slice(&((length + 2) as u16).to_le_bytes());
    header[8..16].copy_from_slice(&(info + UNICODE_STRING_BYTES).to_le_bytes());
    if uaccess::copy_to_user(info, &header).is_err()
        || uaccess::copy_to_user(info + UNICODE_STRING_BYTES, &text).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    STATUS_SUCCESS
}

fn mapped_filename_text(path: &str) -> alloc::vec::Vec<u8> {
    let mut text = alloc::vec::Vec::with_capacity(path.len() * 2 + 2);
    for unit in path.encode_utf16() { text.extend_from_slice(&unit.to_le_bytes()); }
    text.extend_from_slice(&0u16.to_le_bytes());
    text
}
#[cfg(test)]
#[path = "nt_dispatch/tests.rs"]
mod tests;
