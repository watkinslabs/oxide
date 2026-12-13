use super::*;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum ServerRequest { CloseHandle, CreateEvent, EventOp, QueryEvent, Select, CreateMutex, ReleaseMutex, QueryMutex, CreateSemaphore, ReleaseSemaphore, QuerySemaphore, CreateMapping, OpenMapping, GetMappingInfo, GetImageMapAddress, MapView, MapImageView, GetImageViewInfo, UnmapView, GetNextConsoleRequest }

pub(super) fn select_opcode_kind(op: u32) -> Option<u32> {
    match op { SERVER_SELECT_WAIT => Some(0), SERVER_SELECT_WAIT_ALL => Some(1), _ => None }
}

pub(super) fn server_request_kind(request: u32) -> Option<ServerRequest> {
    match request {
        SERVER_REQ_CLOSE_HANDLE => Some(ServerRequest::CloseHandle),
        SERVER_REQ_CREATE_EVENT => Some(ServerRequest::CreateEvent),
        SERVER_REQ_EVENT_OP => Some(ServerRequest::EventOp),
        SERVER_REQ_QUERY_EVENT => Some(ServerRequest::QueryEvent),
        SERVER_REQ_SELECT => Some(ServerRequest::Select),
        SERVER_REQ_CREATE_MUTEX => Some(ServerRequest::CreateMutex),
        SERVER_REQ_RELEASE_MUTEX => Some(ServerRequest::ReleaseMutex),
        SERVER_REQ_QUERY_MUTEX => Some(ServerRequest::QueryMutex),
        SERVER_REQ_CREATE_SEMAPHORE => Some(ServerRequest::CreateSemaphore),
        SERVER_REQ_RELEASE_SEMAPHORE => Some(ServerRequest::ReleaseSemaphore),
        SERVER_REQ_QUERY_SEMAPHORE => Some(ServerRequest::QuerySemaphore),
        SERVER_REQ_CREATE_MAPPING => Some(ServerRequest::CreateMapping),
        SERVER_REQ_OPEN_MAPPING => Some(ServerRequest::OpenMapping),
        SERVER_REQ_GET_MAPPING_INFO => Some(ServerRequest::GetMappingInfo),
        SERVER_REQ_GET_IMAGE_MAP_ADDRESS => Some(ServerRequest::GetImageMapAddress),
        SERVER_REQ_MAP_VIEW => Some(ServerRequest::MapView),
        SERVER_REQ_MAP_IMAGE_VIEW => Some(ServerRequest::MapImageView),
        SERVER_REQ_GET_IMAGE_VIEW_INFO => Some(ServerRequest::GetImageViewInfo),
        SERVER_REQ_UNMAP_VIEW => Some(ServerRequest::UnmapView),
        SERVER_REQ_GET_NEXT_CONSOLE_REQUEST => Some(ServerRequest::GetNextConsoleRequest),
        _ => None,
    }
}

pub(super) fn windows_time_ticks(realtime_ns: u64) -> u64 {
    NT_EPOCH_100NS.saturating_add(realtime_ns.saturating_div(100))
}

pub(super) fn valid_unwind_type(value: u32) -> bool { value & !UNW_FLAG_MASK == 0 }

pub(super) fn wine_handle_flags(attributes: u32) -> u32 {
    if attributes & WINE_OBJ_INHERIT != 0 { NT_HANDLE_INHERIT } else { 0 }
}

/// Rights a handle made from a Unix descriptor records: the file mapping of
/// the request, exactly as an open by name. An unmapped `GENERIC_READ`
/// admitted no read at all; no right at all is `STATUS_ACCESS_DENIED`. # C: O(1)
pub(super) fn fd_handle_access(access: u32) -> Result<u32, u64> {
    crate::nt_access::open_access(&crate::nt_access::FILE, access)
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn unix_fd_to_handle(args: u64) -> u64 {
    let Ok(fd) = uaccess::get_user_u32(args) else { return STATUS_INVALID_PARAMETER; };
    let Some(access_address) = wine_arg(args, 4) else { return STATUS_INVALID_PARAMETER; };
    let Some(attributes_address) = wine_arg(args, 8) else { return STATUS_INVALID_PARAMETER; };
    let Some(output_address) = wine_arg(args, 16) else { return STATUS_INVALID_PARAMETER; };
    let Ok(access) = uaccess::get_user_u32(access_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(attributes) = uaccess::get_user_u32(attributes_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(output) = uaccess::get_user_u64(output_address) else { return STATUS_INVALID_PARAMETER; };
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    let Some(fdt) = cur.clone_fd_table() else { return STATUS_INVALID_PARAMETER; };
    let Ok(file) = fdt.get(fd as i32) else { return STATUS_INVALID_HANDLE; };
    let granted = match fd_handle_access(access) { Ok(granted) => granted, Err(status) => return status };
    let object = cur.thread_group.nt_handles().new_file(file);
    let Some(handle) = cur.thread_group.nt_handles().insert(object, granted) else { return STATUS_INVALID_HANDLE; };
    if cur.thread_group.nt_handles().set_flags(handle, wine_handle_flags(attributes)).is_none() {
        let _ = cur.thread_group.nt_handles().close(handle);
        return STATUS_INVALID_HANDLE;
    }
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() {
        let _ = cur.thread_group.nt_handles().close(handle);
        STATUS_INVALID_PARAMETER
    } else { STATUS_SUCCESS }
}

#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn unix_fd_to_handle(_args: u64) -> u64 { STATUS_INVALID_PARAMETER }

#[cfg(target_os = "oxide-kernel")]
pub(super) fn unix_handle_to_fd(args: u64) -> u64 {
    let Ok(raw_handle) = uaccess::get_user_u32(args) else { return STATUS_INVALID_PARAMETER; };
    let (Some(access_address), Some(output_fd_address), Some(output_options_address)) =
        (wine_arg(args, 4), wine_arg(args, 16), wine_arg(args, 24)) else { return STATUS_INVALID_PARAMETER; };
    let Ok(access) = uaccess::get_user_u32(access_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(output_fd) = uaccess::get_user_u64(output_fd_address) else { return STATUS_INVALID_PARAMETER; };
    let Ok(output_options) = uaccess::get_user_u64(output_options_address) else { return STATUS_INVALID_PARAMETER; };
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    let object = match cur.thread_group.nt_handles().get_checked(sched::nt_object::NtHandle::from_raw(raw_handle), None, access) {
        Ok(object) => object,
        Err(error) => return u64::from(error.status()),
    };
    // File mappings expose their file directly; image mappings expose the
    // retained file through the section object. Wine's image mapper asks for
    // this descriptor after `get_mapping_info` so it can copy PE spans into
    // the view before publishing the image view back to the server.
    let file = object.file().or_else(|| object.section().and_then(|section| section.file()));
    let Some(file) = file else { return STATUS_OBJECT_TYPE_MISMATCH; };
    let Some(fdt) = cur.clone_fd_table() else { return STATUS_INVALID_PARAMETER; };
    let Ok(fd) = fdt.alloc(file) else { return STATUS_NO_MEMORY; };
    let options = object.file_info().map(|info| info.options).unwrap_or(0);
    if uaccess::put_user_u32(output_fd, fd as u32).is_err() || uaccess::put_user_u32(output_options, options).is_err() {
        let _ = fdt.close(fd);
        STATUS_INVALID_PARAMETER
    } else { STATUS_SUCCESS }
}

#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn unix_handle_to_fd(_args: u64) -> u64 { STATUS_INVALID_PARAMETER }

#[cfg(target_os = "oxide-kernel")]
fn server_select(args: u64) -> u64 {
    let Some(data_count_address) = wine_arg(args, SERVER_DATA_COUNT) else { return STATUS_INVALID_PARAMETER; };
    let Ok(data_count) = uaccess::get_user_u32(data_count_address) else { return STATUS_INVALID_PARAMETER; };
    if data_count != 2 { return server_reply(args, STATUS_INVALID_PARAMETER); }
    let (Some(result_ptr_address), Some(result_size_address)) = (wine_arg(args, SERVER_DATA_ZERO_PTR), wine_arg(args, SERVER_DATA_ZERO_SIZE)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(result_ptr) = uaccess::get_user_u64(result_ptr_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(result_size) = uaccess::get_user_u32(result_size_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    if result_ptr == 0 || result_size != SERVER_APC_RESULT_BYTES { return server_reply(args, STATUS_INVALID_PARAMETER); }
    let (Some(data_ptr_address), Some(data_size_address), Some(request_size_address)) = (wine_arg(args, SERVER_DATA_ONE_PTR), wine_arg(args, SERVER_DATA_ONE_SIZE), wine_arg(args, SERVER_REQUEST_SIZE)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(data_ptr) = uaccess::get_user_u64(data_ptr_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(data_size) = uaccess::get_user_u32(data_size_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(request_size) = uaccess::get_user_u32(request_size_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    if SERVER_APC_RESULT_BYTES.checked_add(data_size) != Some(request_size) { return server_reply(args, STATUS_INVALID_PARAMETER); }
    if data_ptr == 0 || data_size < 8 || data_size > 4 + SERVER_SELECT_MAX_HANDLES * 4 || data_size % 4 != 0 { return server_reply(args, STATUS_INVALID_PARAMETER); }
    let Ok(op) = uaccess::get_user_u32(data_ptr) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Some(wait_type) = select_opcode_kind(op) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let count = (data_size - 4) / 4;
    let (Some(flags_address), Some(timeout_address)) = (wine_arg(args, 12), wine_arg(args, SERVER_SELECT_TIMEOUT)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(flags) = uaccess::get_user_u32(flags_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(timeout) = uaccess::get_user_u64(timeout_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let mut restore_timeout = None;
    let timeout_ptr = match crate::nt_wine_timeout::to_nt_timeout(timeout, timekeeper::monotonic_ns(), SERVER_TIMEOUT_INFINITE) {
        Ok(None) => 0,
        Ok(Some(converted)) => {
            if converted as u64 != timeout {
                if uaccess::put_user_u64(timeout_address, converted as u64).is_err() { return server_reply(args, STATUS_INVALID_PARAMETER); }
                restore_timeout = Some(timeout);
            }
            timeout_address
        }
        Err(()) => return server_reply(args, STATUS_INVALID_PARAMETER),
    };
    let result = crate::nt_dispatch::dispatch(NtCall {
        service: NtService::WaitForMultipleObjects,
        args: syscall::SyscallArgs { a0: count as u64, a1: wine_arg(data_ptr, 4).unwrap_or(0), a2: wait_type as u64,
            a3: (flags & SERVER_SELECT_ALERTABLE) as u64, a4: timeout_ptr, a5: 0 },
    });
    if let Some(original) = restore_timeout {
        if uaccess::put_user_u64(timeout_address, original).is_err() { return server_reply(args, STATUS_INVALID_PARAMETER); }
    }
    let Some(signaled_address) = wine_arg(args, SERVER_SELECT_REPLY_SIGNALED) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::put_user_u32(signaled_address, (result < SERVER_SELECT_MAX_HANDLES as u64) as u32).is_err() { STATUS_INVALID_PARAMETER } else { result }
}

#[cfg(not(target_os = "oxide-kernel"))]
fn server_select(_args: u64) -> u64 { STATUS_INVALID_PARAMETER }

#[cfg(target_os = "oxide-kernel")]
pub(super) fn wine_object_path(args: u64, request_size: u32, table: &sched::nt_object::NtHandleTable) -> Result<crate::nt_directory::WineObject, u64> {
    if request_size == 0 { return Ok(crate::nt_directory::WineObject { path: None, attributes: 0, sd: None }); }
    let data_count = uaccess::get_user_u32(wine_arg(args, SERVER_DATA_COUNT).ok_or(STATUS_INVALID_PARAMETER)?).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let data = uaccess::get_user_u64(wine_arg(args, SERVER_DATA_ZERO_PTR).ok_or(STATUS_INVALID_PARAMETER)?).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let size = uaccess::get_user_u32(wine_arg(args, SERVER_DATA_ZERO_SIZE).ok_or(STATUS_INVALID_PARAMETER)?).map_err(|_| STATUS_INVALID_PARAMETER)?;
    if data_count != 1 || data == 0 || size != request_size { return Err(STATUS_INVALID_PARAMETER); }
    crate::nt_directory::resolve_wine_object_path(data, size, table)
}

/// Server create tail, the request-side twin of the native create service:
/// name `object` from the request's object attributes (or open the object
/// holding the name under `OBJ_OPENIF`), install a handle with the mapped
/// `access` and the requested inheritance, and write it at `reply_offset`.
/// Returns the reply status. # C: O(depth × N_namespace + N_handles)
#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_create_named(args: u64, request_size: u32, table: &sched::nt_object::NtHandleTable,
                                  object: alloc::sync::Arc<sched::nt_object::NtObject>, access: u32, reply_offset: u64) -> u64 {
    let named = match wine_object_path(args, request_size, table) { Ok(named) => named, Err(status) => return server_reply(args, status) };
    let security = crate::nt_named_create::Security { sd: named.sd.as_ref(), subject: &crate::nt_named_object::caller_subject };
    let (handle, status) = match crate::nt_named_create::create_in(table, named.path.as_ref(), named.attributes, object, access, crate::nt_named_create::named_create, &security) {
        Ok(result) => result, Err(status) => return server_reply(args, status),
    };
    let Some(reply_address) = wine_arg(args, reply_offset) else { let _ = table.close(handle); return server_reply(args, STATUS_INVALID_PARAMETER); };
    if uaccess::put_user_u64(reply_address, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return server_reply(args, STATUS_INVALID_PARAMETER); }
    server_reply(args, status)
}

#[cfg(target_os = "oxide-kernel")]
/// Reply header of a fixed-size reply: `error` at offset 0, variable-data
/// size 0 at offset 4. The first reply field (offset 8) is the caller's and
/// is not touched. # C: O(1)
pub(super) fn server_reply(args: u64, status: u64) -> u64 {
    let Some(reply_size_address) = wine_arg(args, SERVER_REPLY_DATA_SIZE) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::put_user_u32(args, status as u32).is_err() || uaccess::put_user_u32(reply_size_address, 0).is_err() { STATUS_INVALID_PARAMETER } else { status }
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn server_call(args: u64) -> u64 {
    if args == 0 { return STATUS_INVALID_PARAMETER; }
    let Ok(request) = uaccess::get_user_u32(args) else { return STATUS_INVALID_PARAMETER; };
    let Some(request_size_address) = wine_arg(args, SERVER_REQUEST_SIZE) else { return STATUS_INVALID_PARAMETER; };
    let Ok(request_size) = uaccess::get_user_u32(request_size_address) else { return STATUS_INVALID_PARAMETER; };
    if super::device::is_device_request(request) { return super::device::dispatch(request, args, request_size); }
    let Some(request) = server_request_kind(request) else { return server_reply(args, STATUS_NOT_IMPLEMENTED); };
    if request_size != 0 && !matches!(request, ServerRequest::Select | ServerRequest::CreateEvent | ServerRequest::CreateMutex | ServerRequest::CreateSemaphore | ServerRequest::CreateMapping | ServerRequest::OpenMapping | ServerRequest::MapImageView | ServerRequest::GetNextConsoleRequest) { return server_reply(args, STATUS_INVALID_PARAMETER); }
    if matches!(request, ServerRequest::Select) { return server_select(args); }
    if matches!(request, ServerRequest::GetNextConsoleRequest) { return super::console::next_console_request(args, request_size); }
    let Some(cur) = sched::live::current() else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let table = cur.thread_group.nt_handles();
    if matches!(request, ServerRequest::CreateMapping) { return mapping::server_create_mapping(args, request_size, &table); }
    if matches!(request, ServerRequest::OpenMapping) { return mapping::server_open_mapping(args, request_size, &table); }
    if matches!(request, ServerRequest::GetMappingInfo) { return mapping::server_get_mapping_info(args, &table); }
    if matches!(request, ServerRequest::MapView) { return server_reply(args, mapping::server_map_view(args, &table)); }
    if matches!(request, ServerRequest::MapImageView) { return server_reply(args, mapping::server_map_image_view(args, &table)); }
    if matches!(request, ServerRequest::GetImageMapAddress) { return mapping::server_get_image_map_address(args, &table); }
    if matches!(request, ServerRequest::GetImageViewInfo) { return mapping::server_get_image_view_info(args, &table); }
    if matches!(request, ServerRequest::UnmapView) { return server_reply(args, mapping::server_unmap_view(args)); }
    let status = match request {
        ServerRequest::CloseHandle => {
            let Some(handle_address) = wine_arg(args, SERVER_HANDLE) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(raw) = uaccess::get_user_u32(handle_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            // One close owner: the same cleanup hooks as NtClose.
            crate::nt_dispatch::close_native_handle(&table, raw)
        }
        ServerRequest::CreateEvent => {
            let (Some(access_address), Some(manual_address), Some(initial_address)) = (wine_arg(args, SERVER_HANDLE), wine_arg(args, SERVER_EVENT_MANUAL_RESET), wine_arg(args, SERVER_EVENT_INITIAL_STATE)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(access) = uaccess::get_user_u32(access_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(manual) = uaccess::get_user_u32(manual_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(initial) = uaccess::get_user_u32(initial_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            if manual > 1 || initial > 1 { STATUS_INVALID_PARAMETER } else {
                return server_create_named(args, request_size, &table, table.new_event(manual != 0, initial != 0), access, SERVER_REPLY_HANDLE);
            }
        }
        ServerRequest::EventOp => {
            let (Some(handle_address), Some(op_address)) = (wine_arg(args, SERVER_HANDLE), wine_arg(args, SERVER_EVENT_OP)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(raw) = uaccess::get_user_u32(handle_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(op) = uaccess::get_user_u32(op_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let handle = sched::nt_object::NtHandle::from_raw(raw);
            let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Event), EVENT_MODIFY_STATE) { Ok(object) => object, Err(error) => return server_reply(args, u64::from(error.status())) };
            if let Some(event) = object.event() {
                let old = match op { 0 => event.pulse(), 1 => event.set(), 2 => event.reset(), _ => return server_reply(args, STATUS_INVALID_PARAMETER) };
                let Some(reply_address) = wine_arg(args, SERVER_REPLY_STATE) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
                if uaccess::put_user_u32(reply_address, old as u32).is_err() { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
            } else { STATUS_INVALID_HANDLE }
        }
        ServerRequest::QueryEvent => {
            let Some(handle_address) = wine_arg(args, SERVER_HANDLE) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(raw) = uaccess::get_user_u32(handle_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let handle = sched::nt_object::NtHandle::from_raw(raw);
            let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Event), EVENT_QUERY_STATE) { Ok(object) => object, Err(error) => return server_reply(args, u64::from(error.status())) };
            let Some(event) = object.event() else { return server_reply(args, STATUS_INVALID_HANDLE); };
            let (Some(manual_address), Some(state_address)) = (wine_arg(args, SERVER_REPLY_MANUAL_RESET), wine_arg(args, SERVER_REPLY_EVENT_STATE)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            if uaccess::put_user_u32(manual_address, event.is_manual_reset() as u32).is_err() || uaccess::put_user_u32(state_address, event.is_signaled() as u32).is_err() { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
        }
        ServerRequest::CreateMutex => {
            let (Some(access_address), Some(owned_address)) = (wine_arg(args, SERVER_SYNC_ACCESS), wine_arg(args, SERVER_SYNC_VALUE)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(access) = uaccess::get_user_u32(access_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(owned) = uaccess::get_user_u32(owned_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            if owned > 1 { STATUS_INVALID_PARAMETER } else {
                return server_create_named(args, request_size, &table, table.new_mutant((owned != 0).then_some(cur.tid as u64)), access, SERVER_REPLY_VALUE);
            }
        }
        ServerRequest::ReleaseMutex => {
            let Some(handle_address) = wine_arg(args, SERVER_HANDLE) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(raw) = uaccess::get_user_u32(handle_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let handle = sched::nt_object::NtHandle::from_raw(raw);
            let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Mutant), 0) { Ok(object) => object, Err(error) => return server_reply(args, u64::from(error.status())) };
            let Some(mutant) = object.mutant() else { return server_reply(args, STATUS_INVALID_HANDLE); };
            // The reply carries the recursion count; the client reports `1 - count`.
            let (status, previous) = match mutant.release(cur.tid as u64) { Ok(previous) => (STATUS_SUCCESS, previous), Err(()) => (STATUS_MUTANT_NOT_OWNED, mutant.current_count()) };
            let Some(reply_address) = wine_arg(args, SERVER_REPLY_VALUE) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            if uaccess::put_user_u32(reply_address, sched::nt_object::mutant_server_count(previous)).is_err() { STATUS_INVALID_PARAMETER } else { status }
        }
        ServerRequest::QueryMutex => {
            let Some(handle_address) = wine_arg(args, SERVER_HANDLE) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(raw) = uaccess::get_user_u32(handle_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let handle = sched::nt_object::NtHandle::from_raw(raw);
            let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Mutant), MUTANT_QUERY_STATE) { Ok(object) => object, Err(error) => return server_reply(args, u64::from(error.status())) };
            let Some(mutant) = object.mutant() else { return server_reply(args, STATUS_INVALID_HANDLE); };
            let (count, owned, abandoned) = mutant.basic_info(cur.tid as u64);
            let (Some(count_address), Some(owned_address), Some(abandoned_address)) = (wine_arg(args, SERVER_REPLY_VALUE), wine_arg(args, SERVER_REPLY_VALUE_TWO), wine_arg(args, SERVER_REPLY_VALUE_THREE)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            if uaccess::put_user_u32(count_address, sched::nt_object::mutant_server_count(count)).is_err() || uaccess::put_user_u32(owned_address, owned as u32).is_err() || uaccess::put_user_u32(abandoned_address, abandoned as u32).is_err() { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
        }
        ServerRequest::CreateSemaphore => {
            let (Some(access_address), Some(initial_address), Some(maximum_address)) = (wine_arg(args, SERVER_SYNC_ACCESS), wine_arg(args, SERVER_SYNC_VALUE), wine_arg(args, SERVER_SYNC_VALUE_TWO)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(access) = uaccess::get_user_u32(access_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(initial) = uaccess::get_user_u32(initial_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(maximum) = uaccess::get_user_u32(maximum_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            if maximum == 0 || initial > maximum { STATUS_INVALID_PARAMETER } else {
                return server_create_named(args, request_size, &table, table.new_semaphore(initial as i64, maximum as i64), access, SERVER_REPLY_VALUE);
            }
        }
        ServerRequest::ReleaseSemaphore => {
            let (Some(handle_address), Some(count_address)) = (wine_arg(args, SERVER_HANDLE), wine_arg(args, SERVER_SYNC_VALUE)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(raw) = uaccess::get_user_u32(handle_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(count) = uaccess::get_user_u32(count_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let handle = sched::nt_object::NtHandle::from_raw(raw);
            let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Semaphore), SEMAPHORE_MODIFY_STATE) { Ok(object) => object, Err(error) => return server_reply(args, u64::from(error.status())) };
            let Some(semaphore) = object.semaphore() else { return server_reply(args, STATUS_INVALID_HANDLE); };
            let Some(previous) = semaphore.release(count) else { return server_reply(args, STATUS_SEMAPHORE_LIMIT_EXCEEDED); };
            let Some(reply_address) = wine_arg(args, SERVER_REPLY_VALUE) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            if uaccess::put_user_u32(reply_address, previous).is_err() { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
        }
        ServerRequest::QuerySemaphore => {
            let Some(handle_address) = wine_arg(args, SERVER_HANDLE) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let Ok(raw) = uaccess::get_user_u32(handle_address) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            let handle = sched::nt_object::NtHandle::from_raw(raw);
            let object = match table.get_checked(handle, Some(sched::nt_object::NtObjectType::Semaphore), SEMAPHORE_QUERY_STATE) { Ok(object) => object, Err(error) => return server_reply(args, u64::from(error.status())) };
            let Some(semaphore) = object.semaphore() else { return server_reply(args, STATUS_INVALID_HANDLE); };
            let (current, maximum) = semaphore.counts();
            let (Some(current_address), Some(maximum_address)) = (wine_arg(args, SERVER_REPLY_VALUE), wine_arg(args, SERVER_REPLY_VALUE_TWO)) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
            if uaccess::put_user_u32(current_address, current).is_err() || uaccess::put_user_u32(maximum_address, maximum).is_err() { STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
        }
        ServerRequest::Select | ServerRequest::CreateMapping | ServerRequest::OpenMapping | ServerRequest::GetMappingInfo | ServerRequest::GetImageMapAddress | ServerRequest::MapView | ServerRequest::MapImageView | ServerRequest::GetImageViewInfo | ServerRequest::UnmapView | ServerRequest::GetNextConsoleRequest => STATUS_INVALID_PARAMETER,
    };
    server_reply(args, status)
}

#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn server_call(_args: u64) -> u64 { STATUS_INVALID_PARAMETER }
