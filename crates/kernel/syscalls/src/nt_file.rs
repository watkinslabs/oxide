//! Native NT file adapter over the existing VFS open and I/O descriptions.

#![cfg(target_os = "oxide-kernel")]

extern crate alloc;
use alloc::string::String;
use alloc::vec;
use syscall::errno::Errno;
use syscall::nt::{NtCall, NtCreateFileRequest, NtFileCall, NtFileIoRequest, NtOpenFileRequest, NtService};
use crate::nt_file_policy::{CreateDisposition, FILE_OBJECTID_BUFFER_SIZE};
use crate::nt_file_info::{BASIC_SIZE, NETWORK_OPEN_SIZE, STANDARD_SIZE};

const STATUS_SUCCESS: u64 = 0;
const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_OBJECT_NAME_COLLISION: u64 = 0xc000_0035;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_SHARING_VIOLATION: u64 = 0xc000_0043;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_NOT_FOUND: u64 = 0xc000_0225;
const STATUS_CANCELLED: u64 = 0xc000_0120;
const STATUS_TIMEOUT: u64 = 0x0000_0102;
const STATUS_END_OF_FILE: u64 = 0xc000_0011;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_LIST_DIRECTORY: u32 = 0x0001;
const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_DIRECTORY_FILE: u32 = 0x1;
/// `FILE_CREATE`: the named-pipe disposition that must not reuse an instance.
const FILE_CREATE: u32 = 2;
/// The reserved byte offset that asks a read or write to use the file's own
/// position rather than an absolute one.
const FILE_USE_FILE_POINTER_POSITION: i64 = -2;
const MAX_NT_IO: usize = 16 * 1024 * 1024;
const FILE_BASIC_INFORMATION: u32 = 4;
const FILE_STANDARD_INFORMATION: u32 = 5;
const FILE_POSITION_INFORMATION: u32 = 14;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;
const FILE_RENAME_INFORMATION: u32 = 10;
const FILE_DISPOSITION_INFORMATION: u32 = 13;
const FILE_INTERNAL_INFORMATION: u32 = 6;
const FILE_EA_INFORMATION: u32 = 7;
const FILE_ACCESS_INFORMATION: u32 = 8;
const FILE_MODE_INFORMATION: u32 = 16;
const FILE_NAME_INFORMATION: u32 = 9;
const FILE_ALIGNMENT_INFORMATION: u32 = 17;
const FILE_ALL_INFORMATION: u32 = 18;
/// Class minimum sizes: the fixed record plus one name unit, aligned.
const FILE_NAME_INFORMATION_MIN: usize = 8;
const FILE_ALL_INFORMATION_MIN: usize = 104;
/// `FILE_ALL_INFORMATION.InternalInformation` offset.
const ALL_INTERNAL: usize = 64;
const FILE_NETWORK_OPEN_INFORMATION: u32 = 34;
const FILE_ATTRIBUTE_TAG_INFORMATION: u32 = 35;
const FILE_PIPE_INFORMATION: u32 = 23;
const FILE_PIPE_LOCAL_INFORMATION: u32 = 24;
const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
const STATUS_INSTANCE_NOT_AVAILABLE: u64 = 0xc000_00ab;
const STATUS_PIPE_BUSY: u64 = 0xc000_00ae;
const STATUS_PIPE_DISCONNECTED: u64 = 0xc000_00b0;
const STATUS_PIPE_EMPTY: u64 = 0xc000_00d9;
const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
const FSCTL_PIPE_DISCONNECT: u32 = 0x0011_0004;
const FSCTL_PIPE_LISTEN: u32 = 0x0011_0008;
const FSCTL_PIPE_PEEK: u32 = 0x0011_000c;
const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_0014;
const FSCTL_GET_OBJECT_ID: u32 = 0x0009_009c;
const STATUS_PENDING: u64 = 0x0000_0103;
const EVENT_MODIFY_STATE: u32 = 0x0002;
const STATUS_PIPE_CONNECTED: u64 = 0xc000_00b2;
const REGISTRY_HIVE_MAX_BYTES: usize = 16 * 1024 * 1024;

fn put_io_status_information(io_status: u64, information: u64) -> Result<(), ()> {
    let address = io_status.checked_add(8).ok_or(())?;
    uaccess::put_user_u64(address, information).map_err(|_| ())
}

/// Dispatch the implemented synchronous NT file operations. # C: O(path) + O(bytes)
pub fn dispatch(call: NtFileCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    match call {
        NtFileCall::QueryAttributes { attributes, information } => query_attributes(cur, attributes.as_u64(), information.as_u64()),
        NtFileCall::QueryFullAttributes { attributes, information } => query_full_attributes(cur, attributes.as_u64(), information.as_u64()),
        NtFileCall::Create { request } => open_create(cur, request.as_u64()),
        NtFileCall::Open { request } => open_existing(cur, request.as_u64(), false),
        NtFileCall::Read { request } => io(cur, request.as_u64(), false),
        NtFileCall::Write { request } => io(cur, request.as_u64(), true),
        NtFileCall::QueryInformation { request } => query_information(cur, request.as_u64()),
        NtFileCall::QueryVolumeInformation { handle, io_status, information, length, information_class } =>
            crate::nt_file_volume::query(cur, handle, io_status.as_u64(), information.as_u64(), length, information_class),
        NtFileCall::SetInformation { request } => set_information(cur, request.as_u64()),
        NtFileCall::QueryDirectory { request } => query_directory(cur, request.as_u64()),
        // The two lock services are claimed by the native Windows-convention
        // path above; a request-block form of them has no caller and must not
        // become a second decode of the same arguments.
        NtFileCall::Lock { .. } | NtFileCall::Unlock { .. } => STATUS_INVALID_PARAMETER,
        NtFileCall::Cancel { handle, io_status } => cancel(cur, handle, None, io_status.as_u64()),
        NtFileCall::CancelEx { handle, io, io_status } => cancel(cur, handle, io.map(|ptr| ptr.as_u64()), io_status.as_u64()),
        NtFileCall::CancelSynchronous { handle, io, io_status } => cancel_synchronous(cur, handle, io.map(|ptr| ptr.as_u64()), io_status.as_u64()),
        NtFileCall::Flush { handle, io_status } => flush(cur, handle, io_status.as_u64()),
    }
}

/// Dispatch the direct six-register Windows ABI used by native NTDLL exports.
/// Stack arguments are fetched only for the x86-64 Windows calling convention.
/// # C: O(path) + O(bytes)
pub fn dispatch_native(call: NtCall) -> Option<u64> {
    if let Some(result) = crate::nt_file_scatter::dispatch(call) { return Some(result); }
    if let Some(result) = crate::nt_file_gather::dispatch(call) { return Some(result); }
    if let Some(result) = crate::nt_file_lock::dispatch_native(call) { return Some(result); }
    match call.service {
        NtService::NtCreateNamedPipeFile => Some(native_create_named_pipe(call)),
        NtService::FsControlFile => Some(native_fs_control(call)),
        NtService::CreateFile => Some(native_create(call)),
        NtService::OpenFile => Some(native_open(call)),
        NtService::ReadFile => Some(native_io(call, false)),
        NtService::WriteFile => Some(native_io(call, true)),
        NtService::QueryInformationFile => Some(native_query_information(call)),
        NtService::NtQueryVolumeInformationFile => Some(native_query_volume_information(call)),
        NtService::SetInformationFile => Some(native_set_information(call)),
        NtService::QueryDirectoryFile => Some(native_query_directory(call)),
        _ => None,
    }
}

/// Read one registry hive through the canonical VFS file owner. The registry
/// subsystem consumes the returned bounded envelope; it never opens or reads
/// a host path itself. # C: O(file bytes)
pub(crate) fn read_registry_hive(cur: &sched::Task, attributes: u64) -> Result<alloc::vec::Vec<u8>, u64> {
    if !cur.is_nt_personality() { return Err(STATUS_INVALID_PARAMETER); }
    let path = object_path(attributes).ok_or(STATUS_INVALID_PARAMETER)?;
    let lookup = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path,
        crate::nt_path::windows_lookup_flags())
        .map_err(|_| STATUS_OBJECT_NAME_NOT_FOUND)?;
    if lookup.inode().file_type() != vfs::FileType::Regular { return Err(STATUS_INVALID_PARAMETER); }
    let stat = vfs::generic_fillattr(lookup.inode(), &vfs::IDENTITY);
    let length = usize::try_from(stat.size).map_err(|_| STATUS_INVALID_PARAMETER)?;
    if length == 0 || length > REGISTRY_HIVE_MAX_BYTES { return Err(STATUS_INVALID_PARAMETER); }
    let Some(cred) = crate::pathresolve::file_cred_for(cur) else { return Err(STATUS_ACCESS_DENIED); };
    let file = vfs::file::open_file_path(&lookup, vfs::OpenFlags::O_RDONLY, cred, None).map_err(|_| STATUS_ACCESS_DENIED)?;
    let mut bytes = alloc::vec![0; length];
    let mut at = 0;
    while at < bytes.len() {
        let count = file.read(&mut bytes[at..]).map_err(|_| STATUS_ACCESS_DENIED)?;
        if count == 0 { return Err(STATUS_END_OF_FILE); }
        at += count;
    }
    Ok(bytes)
}

/// Complete one bounded registry hive write before reporting NT save success.
/// # C: O(file bytes)
pub(crate) fn write_registry_hive(file: &vfs::File, bytes: &[u8]) -> u64 {
    if bytes.is_empty() || bytes.len() > REGISTRY_HIVE_MAX_BYTES { return STATUS_INVALID_PARAMETER; }
    let mut at = 0;
    while at < bytes.len() {
        let Ok(count) = file.write(&bytes[at..]) else { return STATUS_UNSUCCESSFUL };
        if count == 0 { return STATUS_UNSUCCESSFUL; }
        at += count;
    }
    if file.vfs_fsync(false).is_err() { return STATUS_UNSUCCESSFUL; }
    STATUS_SUCCESS
}

fn native_fs_control(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(input) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(input_length) = crate::nt_dispatch::stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
    let Some(output) = crate::nt_dispatch::stack_argument(8) else { return STATUS_INVALID_PARAMETER; };
    let Some(output_length) = crate::nt_dispatch::stack_argument(9) else { return STATUS_INVALID_PARAMETER; };
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::device_control(args, [input, input_length, output, output_length]) else {
        return STATUS_INVALID_PARAMETER;
    };
    let handle = sched::nt_object::NtHandle::from_raw(request.file);
    let table = cur.thread_group.nt_handles();
    let Some(object) = table.get(handle, 0) else { return STATUS_INVALID_HANDLE; };
    let code = request.code;
    let (input, output) = (request.input, request.output);
    let input_length = u64::from(request.input_length);
    let output_length = u64::from(request.output_length);
    if code == FSCTL_GET_OBJECT_ID {
        return file_object_id(&object, call.args.a4, output, output_length);
    }
    let Some(endpoint) = object.pipe_endpoint() else { return STATUS_INVALID_HANDLE; };
    if code == FSCTL_PIPE_PEEK {
        if input != 0 || input_length != 0 || output == 0 || output_length < 16 || output_length as usize > MAX_NT_IO { return STATUS_INVALID_PARAMETER; }
        let peek = endpoint.peek(output_length as usize - 16);
        let mut bytes = vec![0u8; 16usize.saturating_add(peek.data.len())];
        bytes[0..4].copy_from_slice(&(peek.state as u32).to_le_bytes());
        bytes[4..8].copy_from_slice(&(peek.available.min(u32::MAX as usize) as u32).to_le_bytes());
        bytes[8..12].copy_from_slice(&(peek.messages.min(u32::MAX as usize) as u32).to_le_bytes());
        bytes[12..16].copy_from_slice(&(peek.message_length.min(u32::MAX as usize) as u32).to_le_bytes());
        bytes[16..].copy_from_slice(&peek.data);
        if uaccess::copy_to_user(output, &bytes).is_err() { return STATUS_ACCESS_VIOLATION; }
        if uaccess::put_user_u64(call.args.a4, STATUS_SUCCESS).is_err()
            || put_io_status_information(call.args.a4, bytes.len() as u64).is_err() { return STATUS_ACCESS_VIOLATION; }
        return STATUS_SUCCESS;
    }
    if code == FSCTL_PIPE_TRANSCEIVE {
        if input == 0 || input_length == 0 || output == 0 || output_length == 0
            || input_length as usize > MAX_NT_IO || output_length as usize > MAX_NT_IO { return STATUS_INVALID_PARAMETER; }
        let Some(object) = table.get(handle, FILE_READ_DATA | FILE_WRITE_DATA) else { return STATUS_ACCESS_DENIED; };
        let Some(endpoint) = object.pipe_endpoint() else { return STATUS_INVALID_HANDLE; };
        let mut request = vec![0u8; input_length as usize];
        if uaccess::copy_from_user(&mut request, input).is_err() { return STATUS_ACCESS_VIOLATION; }
        if !matches!(endpoint.write(&request), sched::nt_object::NtPipeIo::Complete(_)) { return STATUS_PIPE_EMPTY; }
        let mut response = vec![0u8; output_length as usize];
        let sched::nt_object::NtPipeIo::Complete(bytes) = endpoint.read(&mut response) else { return STATUS_PIPE_EMPTY; };
        if uaccess::copy_to_user(output, &response[..bytes]).is_err() { return STATUS_ACCESS_VIOLATION; }
        if uaccess::put_user_u64(call.args.a4, STATUS_SUCCESS).is_err()
            || put_io_status_information(call.args.a4, bytes as u64).is_err() { return STATUS_ACCESS_VIOLATION; }
        return STATUS_SUCCESS;
    }
    if code != FSCTL_PIPE_DISCONNECT && code != FSCTL_PIPE_LISTEN {
        let _ = (input, input_length, output, output_length);
        return STATUS_NOT_SUPPORTED;
    }
    if input != 0 || input_length != 0 || output != 0 || output_length != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if code == FSCTL_PIPE_LISTEN {
        let status = match endpoint.listen() {
            sched::nt_object::NtPipeListen::Pending => STATUS_PENDING,
            sched::nt_object::NtPipeListen::Connected => STATUS_PIPE_CONNECTED,
        };
        if uaccess::put_user_u64(call.args.a4, status).is_err()
            || put_io_status_information(call.args.a4, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
        return status;
    }
    if !endpoint.disconnect() { return STATUS_PIPE_DISCONNECTED; }
    if uaccess::put_user_u64(call.args.a4, STATUS_SUCCESS).is_err()
        || put_io_status_information(call.args.a4, 0).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    STATUS_SUCCESS
}

/// Answer the object-identity control a loader issues on every module it
/// opens, from the file's own volume and inode identity. Two names that reach
/// the same file answer the same buffer, which is how a loader recognises a
/// module it has already mapped under a different name.
/// # C: O(1)
fn file_object_id(object: &alloc::sync::Arc<sched::nt_object::NtObject>, io_status: u64,
                  output: u64, output_length: u64) -> u64 {
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    if (output_length as usize) < FILE_OBJECTID_BUFFER_SIZE { return STATUS_BUFFER_TOO_SMALL; }
    if output == 0 { return STATUS_INVALID_PARAMETER; }
    let stat = vfs::generic_fillattr(file.inode(), &vfs::IDENTITY);
    let out = crate::nt_file_policy::object_id_buffer(&stat);
    if uaccess::copy_to_user(output, &out).is_err() { return STATUS_ACCESS_VIOLATION; }
    if uaccess::put_user_u64(io_status, STATUS_SUCCESS).is_err()
        || put_io_status_information(io_status, FILE_OBJECTID_BUFFER_SIZE as u64).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    STATUS_SUCCESS
}

fn native_create_named_pipe(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let mut tail = [0u64; 8];
    let mut index = 0;
    while index < tail.len() {
        let Some(value) = crate::nt_dispatch::stack_argument(6 + index) else { return STATUS_INVALID_PARAMETER; };
        tail[index] = value;
        index += 1;
    }
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::named_pipe_create(args, tail) else { return STATUS_INVALID_PARAMETER; };
    let disposition = request.disposition;
    let timeout_100ns = if request.timeout == 0 { 0 } else {
        match uaccess::get_user_u64(request.timeout) { Ok(value) => value as i64, Err(_) => return STATUS_INVALID_PARAMETER }
    };
    let config = sched::nt_object::NtPipeConfig { pipe_type: request.pipe_type,
        read_mode: request.read_mode, completion_mode: request.completion_mode,
        max_instances: request.max_instances, inbound_quota: request.inbound_quota,
        outbound_quota: request.outbound_quota, timeout_100ns, sharing: request.sharing };
    if !sched::nt_object::NtPipe::validate_create(config, request.access) {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(path) = object_path(request.attributes) else { return STATUS_INVALID_PARAMETER; };
    let table = cur.thread_group.nt_handles();
    let (pipe, state) = if let Some(existing) = sched::nt_object::lookup_object(&path, sched::nt_object::NtObjectType::NamedPipe) {
        let Some(pipe) = existing.pipe() else { return STATUS_INVALID_HANDLE; };
        if pipe.config().sharing != config.sharing || disposition == FILE_CREATE {
            return STATUS_ACCESS_DENIED;
        }
        (pipe, sched::nt_object::NamedObjectState::Existing)
    } else {
        let object = table.new_named_pipe(config);
        let (published, state) = sched::nt_object::publish(&path, object);
        if state != sched::nt_object::NamedObjectState::Created { return STATUS_OBJECT_NAME_NOT_FOUND; }
        let Some(pipe) = published.pipe() else { return STATUS_INVALID_HANDLE; };
        (pipe, state)
    };
    if !pipe.reserve_instance() { return STATUS_INSTANCE_NOT_AVAILABLE; }
    let handle_object = table.new_named_pipe_endpoint(pipe, sched::nt_object::NtPipeSide::Server);
    let Some(handle) = table.insert(handle_object, crate::nt_file_policy::granted_access(request.access)) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::put_user_u64(request.handle_out, u64::from(handle.raw())).is_err() {
        let _ = table.close(handle);
        return STATUS_INVALID_PARAMETER;
    }
    if request.io_status != 0 {
        if uaccess::put_user_u64(request.io_status, STATUS_SUCCESS).is_err()
            || uaccess::put_user_u64(request.io_status + 8, if state == sched::nt_object::NamedObjectState::Created { 2 } else { 1 }).is_err() {
            let _ = table.close(handle);
            return STATUS_INVALID_PARAMETER;
        }
    }
    STATUS_SUCCESS
}

fn native_create(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(share) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(disposition) = crate::nt_dispatch::stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
    let Some(options) = crate::nt_dispatch::stack_argument(8) else { return STATUS_INVALID_PARAMETER; };
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_args::native_create(args, share, disposition, options) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(disposition) = CreateDisposition::decode(request.disposition) else { return STATUS_INVALID_PARAMETER; };
    let status = open_path(cur, request.handle_out, request.desired, request.attributes,
        request.options, request.share, request.file_attributes, disposition);
    if request.io_status != 0 { let _ = uaccess::put_user_u64(request.io_status, status); let _ = uaccess::put_user_u64(request.io_status + 8, 0); }
    status
}

fn native_open(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_args::native_open(args) else { return STATUS_INVALID_PARAMETER; };
    let status = open_path(cur, request.handle_out, request.desired, request.attributes,
        request.options, request.share, 0, CreateDisposition::Open);
    if request.io_status != 0 { let _ = uaccess::put_user_u64(request.io_status, status); let _ = uaccess::put_user_u64(request.io_status + 8, 0); }
    status
}

fn native_io(call: NtCall, write: bool) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(length) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(offset_ptr) = crate::nt_dispatch::stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::file_io(args, length, offset_ptr) else { return STATUS_INVALID_PARAMETER; };
    let offset = if request.offset_ptr == 0 { None } else {
        let Ok(raw) = uaccess::get_user_u64(request.offset_ptr) else { return STATUS_ACCESS_VIOLATION; };
        // An explicit byte offset of zero names the first byte of the file; only
        // the reserved position value asks for the file's own pointer.
        if raw as i64 == FILE_USE_FILE_POINTER_POSITION { None } else { Some(raw) }
    };
    native_io_values(cur, request.file, request.event, request.io_status, request.buffer,
        request.length, offset, write)
}

fn native_io_values(cur: &sched::Task, handle: u32, event: u64, io_status: u64, buffer: u64,
                    length: u32, offset: Option<u64>, write: bool) -> u64 {
    if length as usize > MAX_NT_IO { return STATUS_INVALID_PARAMETER; }
    let required = if write { FILE_WRITE_DATA } else { FILE_READ_DATA };
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let table = cur.thread_group.nt_handles();
    let Some(object) = table.get(native, required) else {
        return if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE };
    };
    let event_status = validate_io_event(cur, event);
    if event_status != STATUS_SUCCESS { return event_status; }
    if let Some(console) = object.condrv() {
        let reply = match crate::nt_condrv::file_io(cur, console, buffer, length, write) { Ok(reply) => reply, Err(status) => return status };
        let status = u64::from(reply.status);
        write_io_status(io_status, status, reply.information);
        signal_io_event(cur, event);
        return status;
    }
    if let Some(endpoint) = object.pipe_endpoint() {
        let mut data = vec![0u8; length as usize];
        let mut result = if write {
            if uaccess::copy_from_user(&mut data, buffer).is_err() { return STATUS_ACCESS_VIOLATION; }
            endpoint.write(&data)
        } else { endpoint.read(&mut data) };
        if matches!(result, sched::nt_object::NtPipeIo::WouldBlock) && endpoint.completion_mode() == 0 {
            let timeout = endpoint.pipe().config().timeout_100ns;
            let deadline = if timeout < 0 {
                timekeeper::monotonic_ns().saturating_add((-timeout as u64).saturating_mul(100))
            } else { 0 };
            // SAFETY: this native NT syscall is executing in process context;
            // the endpoint wait releases all transport locks before parking.
            endpoint.pipe().begin_io(cur.tid, io_status);
            let outcome = unsafe { endpoint.wait_for_io(write, deadline, cur.tid, io_status, timekeeper::monotonic_ns) };
            endpoint.pipe().end_io(cur.tid, io_status);
            if matches!(outcome, sched::nt_object::NtPipeWait::Cancelled) {
                write_io_status(io_status, STATUS_CANCELLED, 0);
                post_completion(&object, io_status, STATUS_CANCELLED, 0); signal_io_event(cur, event);
                return STATUS_CANCELLED;
            }
            if matches!(outcome, sched::nt_object::NtPipeWait::Ready) {
                result = if write { endpoint.write(&data) } else { endpoint.read(&mut data) };
            } else if matches!(outcome, sched::nt_object::NtPipeWait::TimedOut) {
                write_io_status(io_status, STATUS_TIMEOUT, 0);
                post_completion(&object, io_status, STATUS_TIMEOUT, 0); signal_io_event(cur, event);
                return STATUS_TIMEOUT;
            }
        }
        return match result {
            sched::nt_object::NtPipeIo::Complete(bytes) => {
                if !write && uaccess::copy_to_user(buffer, &data[..bytes]).is_err() { return STATUS_ACCESS_VIOLATION; }
                write_io_status(io_status, STATUS_SUCCESS, bytes as u64);
                post_completion(&object, io_status, STATUS_SUCCESS, bytes as u64); signal_io_event(cur, event);
                STATUS_SUCCESS
            }
            sched::nt_object::NtPipeIo::WouldBlock => {
                write_io_status(io_status, STATUS_PIPE_EMPTY, 0);
                post_completion(&object, io_status, STATUS_PIPE_EMPTY, 0); signal_io_event(cur, event);
                STATUS_PIPE_EMPTY
            }
            sched::nt_object::NtPipeIo::BrokenPipe => {
                write_io_status(io_status, STATUS_PIPE_DISCONNECTED, 0);
                post_completion(&object, io_status, STATUS_PIPE_DISCONNECTED, 0); signal_io_event(cur, event);
                STATUS_PIPE_DISCONNECTED
            }
        };
    }
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    let mut data = vec![0u8; length as usize];
    let result = if write {
        if uaccess::copy_from_user(&mut data, buffer).is_err() { return STATUS_ACCESS_VIOLATION; }
        match offset { None => file.write(&data).map(|n| n as u64),
            Some(at) => file.pwrite(&data, at as i64).map(|n| n as u64) }
    } else {
        let result = match offset { None => file.read(&mut data), Some(at) => file.pread(&mut data, at as i64) };
        if let Ok(n) = result { if uaccess::copy_to_user(buffer, &data[..n]).is_err() { return STATUS_ACCESS_VIOLATION; } }
        result.map(|n| n as u64)
    };
    let file_options = object.file_info().map_or(0, |info| info.options);
    match result {
        Ok(0) => {
            write_io_status(io_status, STATUS_END_OF_FILE, 0);
            post_completion(&object, io_status, STATUS_END_OF_FILE, 0); signal_io_event(cur, event);
            crate::nt_file_async_policy::regular_file_return_status(file_options,
                sched::nt_object::NtFileInfo::FD_TYPE_FILE, STATUS_END_OF_FILE, write)
        }
        Ok(bytes) => {
            write_io_status(io_status, STATUS_SUCCESS, bytes);
            post_completion(&object, io_status, STATUS_SUCCESS, bytes); signal_io_event(cur, event);
            crate::nt_file_async_policy::regular_file_return_status(file_options,
                sched::nt_object::NtFileInfo::FD_TYPE_FILE, STATUS_SUCCESS, write)
        }
        Err(error) => {
            let status = crate::nt_file_policy::status_from_errno(-(error as i64));
            write_io_status(io_status, status, 0); post_completion(&object, io_status, status, 0); signal_io_event(cur, event); status
        }
    }
}

/// The six register-or-frame argument slots of one native NT service call, in
/// the order the Windows calling convention places them. # C: O(1)
fn native_args(call: NtCall) -> [u64; 6] {
    [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5]
}

fn native_query_volume_information(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(request) = crate::nt_file_sig::file_information(native_args(call)) else { return STATUS_INVALID_PARAMETER; };
    crate::nt_file_volume::query(cur, request.file, request.io_status, request.buffer,
        request.length, request.class)
}

fn native_query_information(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(request) = crate::nt_file_sig::file_information(native_args(call)) else { return STATUS_INVALID_PARAMETER; };
    query_information_values(cur, request.file, request.io_status, request.buffer,
        request.length, request.class)
}

fn native_set_information(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(request) = crate::nt_file_sig::file_information(native_args(call)) else { return STATUS_INVALID_PARAMETER; };
    set_information_values(cur, request.file, request.io_status, request.buffer,
        request.length, request.class)
}

fn native_query_directory(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let mut tail = [0u64; 5];
    let mut index = 0;
    while index < tail.len() {
        let Some(value) = crate::nt_dispatch::stack_argument(6 + index) else { return STATUS_INVALID_PARAMETER; };
        tail[index] = value;
        index += 1;
    }
    let Some(request) = crate::nt_file_sig::directory_enumeration(native_args(call), tail) else { return STATUS_INVALID_PARAMETER; };
    let Some(mask) = search_mask(request.mask) else { return STATUS_ACCESS_VIOLATION; };
    query_directory_values(cur, request.directory, request.io_status, request.buffer,
        request.length, request.class, (mask, request.single_entry, request.restart))
}

/// Copy the optional `FileName` filter (`UNICODE_STRING`). `None` = unreadable.
fn search_mask(name: u64) -> Option<Option<alloc::vec::Vec<u16>>> {
    use crate::nt_object_name as record;
    if name == 0 { return Some(None); }
    let len = read_u16_at(name, record::NAME_LENGTH).ok()? as usize & !1;
    let mut bytes = vec![0u8; len];
    if len != 0 { uaccess::copy_from_user(&mut bytes, read_u64_at(name, record::NAME_BUFFER).ok()?).ok()?; }
    Some(Some(bytes.chunks_exact(2).map(|p| u16::from_ne_bytes([p[0], p[1]])).collect()))
}

fn query_attributes(cur: &sched::Task, attributes: u64, information: u64) -> u64 {
    if attributes == 0 || information == 0 { return STATUS_ACCESS_VIOLATION; }
    let table = cur.thread_group.nt_handles();
    let Some(path) = object_path_with_root(attributes, &table) else { return STATUS_INVALID_PARAMETER; };
    let lookup = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path,
        crate::nt_path::windows_lookup_flags());
    let vp = match lookup { Ok(vp) => vp, Err(rv) => return lookup_failure_status(&path, rv) };
    let file_type = vp.inode().file_type();
    if file_type != vfs::FileType::Regular && file_type != vfs::FileType::Directory { return STATUS_INVALID_INFO_CLASS; }
    let mut out = [0u8; crate::nt_file_info::BASIC_SIZE];
    nt_stat(vp.inode()).put_basic(&mut out);
    if uaccess::copy_to_user(information, &out).is_err() { STATUS_ACCESS_VIOLATION } else { STATUS_SUCCESS }
}

fn query_full_attributes(cur: &sched::Task, attributes: u64, information: u64) -> u64 {
    if attributes == 0 || information == 0 { return STATUS_ACCESS_VIOLATION; }
    let table = cur.thread_group.nt_handles();
    let Some(path) = object_path_with_root(attributes, &table) else { return STATUS_INVALID_PARAMETER; };
    let lookup = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path,
        crate::nt_path::windows_lookup_flags());
    let vp = match lookup { Ok(vp) => vp, Err(rv) => return lookup_failure_status(&path, rv) };
    let file_type = vp.inode().file_type();
    if file_type != vfs::FileType::Regular && file_type != vfs::FileType::Directory { return STATUS_INVALID_INFO_CLASS; }
    let mut out = [0u8; crate::nt_file_info::NETWORK_OPEN_SIZE];
    nt_stat(vp.inode()).put_network_open(&mut out);
    if uaccess::copy_to_user(information, &out).is_err() { STATUS_ACCESS_VIOLATION } else { STATUS_SUCCESS }
}

fn flush(cur: &sched::Task, handle: u32, io_status: u64) -> u64 {
    if io_status == 0 { return STATUS_ACCESS_VIOLATION; }
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(handle);
    // Wine accepts either write or append access for NtFlushBuffersFile.
    let Some(object) = table.get(native, FILE_WRITE_DATA)
        .or_else(|| table.get(native, FILE_APPEND_DATA)) else {
        return if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE };
    };
    if let Some(console) = object.condrv() {
        let status = u64::from(crate::nt_condrv::flush(cur, console));
        write_io_status(io_status, status, 0);
        return status;
    }
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    let status = match file.vfs_fsync(false) {
        Ok(()) => STATUS_SUCCESS,
        Err(error) => crate::nt_file_policy::status_from_errno(-(error as i64)),
    };
    if uaccess::put_user_u64(io_status, status).is_err()
        || put_io_status_information(io_status, 0).is_err() {
        return STATUS_ACCESS_VIOLATION;
    }
    status
}

fn cancel(cur: &sched::Task, handle: u32, io: Option<u64>, io_status: u64) -> u64 {
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let Some(object) = table.get(native, 0) else { return STATUS_INVALID_HANDLE; };
    let pipe = object.pipe_endpoint();
    if object.file().is_none() && pipe.is_none() { return STATUS_INVALID_HANDLE; }
    let cancelled = pipe.as_ref().is_some_and(|endpoint| endpoint.pipe().cancel_io(cur.tid, io));
    let directory_watch = crate::nt_directory_notify::cancel(handle, cur.tid, io);
    let registry_watch = object.kind() == sched::nt_object::NtObjectType::Key
        && crate::nt_registry::cancel(object.id(), cur.tid, io);
    let status = if io.is_some() && !cancelled && !directory_watch && !registry_watch { STATUS_NOT_FOUND } else { STATUS_SUCCESS };
    if uaccess::put_user_u64(io_status, status).is_err() || put_io_status_information(io_status, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
    status
}

fn cancel_synchronous(cur: &sched::Task, handle: u64, _io: Option<u64>, io_status: u64) -> u64 {
    if io_status == 0 { return STATUS_ACCESS_VIOLATION; }
    let table = cur.thread_group.nt_handles();
    let valid = if handle == u64::MAX - 1 {
        true
    } else if handle <= u32::MAX as u64 {
        let native = sched::nt_object::NtHandle::from_raw(handle as u32);
        table.get(native, 0).map(|object| object.kind() == sched::nt_object::NtObjectType::Thread).unwrap_or(false)
    } else { false };
    if !valid { return STATUS_INVALID_HANDLE; }
    if uaccess::put_user_u64(io_status, STATUS_NOT_FOUND).is_err() || put_io_status_information(io_status, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
    STATUS_NOT_FOUND
}

fn read_u16(addr: u64) -> Result<u16, u64> { uaccess::get_user_u16(addr).map_err(|_| STATUS_INVALID_PARAMETER) }
fn read_u16_at(addr: u64, offset: u64) -> Result<u16, u64> { read_u16(addr.checked_add(offset).ok_or(STATUS_INVALID_PARAMETER)?) }
fn read_u32(addr: u64) -> Result<u32, u64> { uaccess::get_user_u32(addr).map_err(|_| STATUS_INVALID_PARAMETER) }
fn read_u64(addr: u64) -> Result<u64, u64> { uaccess::get_user_u64(addr).map_err(|_| STATUS_INVALID_PARAMETER) }
fn read_u32_at(addr: u64, offset: u64) -> Result<u32, u64> { read_u32(addr.checked_add(offset).ok_or(STATUS_INVALID_PARAMETER)?) }
fn read_u64_at(addr: u64, offset: u64) -> Result<u64, u64> { read_u64(addr.checked_add(offset).ok_or(STATUS_INVALID_PARAMETER)?) }

fn open_create(cur: &sched::Task, addr: u64) -> u64 {
    let request = match (read_u64(addr), read_u32_at(addr, 8), read_u64_at(addr, 16),
        read_u64_at(addr, 24), read_u32_at(addr, 32), read_u32_at(addr, 36),
        read_u32_at(addr, 40), read_u32_at(addr, 44)) {
        (Ok(handle), Ok(desired_access), Ok(object_attributes), Ok(allocation_size),
         Ok(file_attributes), Ok(share_access), Ok(disposition), Ok(options)) =>
            NtCreateFileRequest { handle, desired_access, object_attributes, allocation_size,
                file_attributes, share_access, disposition, options },
        _ => return STATUS_INVALID_PARAMETER,
    };
    if request.handle == 0 || request.object_attributes == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(disposition) = CreateDisposition::decode(request.disposition) else { return STATUS_INVALID_PARAMETER; };
    open_path(cur, request.handle, request.desired_access, request.object_attributes,
        request.options, request.share_access, request.file_attributes, disposition)
}

fn open_existing(cur: &sched::Task, addr: u64, _create: bool) -> u64 {
    let request = match (read_u64(addr), read_u32_at(addr, 8), read_u64_at(addr, 16),
        read_u32_at(addr, 24), read_u32_at(addr, 28)) {
        (Ok(handle), Ok(desired_access), Ok(object_attributes), Ok(share_access), Ok(options)) =>
            NtOpenFileRequest { handle, desired_access, object_attributes, share_access, options },
        _ => return STATUS_INVALID_PARAMETER,
    };
    if request.handle == 0 || request.object_attributes == 0 { return STATUS_INVALID_PARAMETER; }
    open_path(cur, request.handle, request.desired_access, request.object_attributes, request.options,
        request.share_access, 0, CreateDisposition::Open)
}

/// Failing NT opens the boot log has already named, and the process they were
/// charged to. A healthy run makes none; a failing one makes a bounded burst
/// while a loader walks its search path, and the whole point is that the first
/// of them names the path.
static REPORTED_OPEN_FAILURES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static REPORTED_OPEN_FAILURES_OWNER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Cap on reported failures per process. A loader walks a search path and most
/// candidates are absent, so the burst is bounded rather than filtered: an
/// absent name is exactly the result a missing-module failure is made of, and
/// excluding it hid the one line that mattered.
const MAX_REPORTED_OPEN_FAILURES: u32 = 512;

/// Report one failing NT path open, against the failing process's own budget.
/// Two evenings were spent inferring which path a loader could not open from
/// the status it reported afterwards, which names neither the path nor the
/// reason; a second was spent on a trace that a machine-wide cap had already
/// silenced before the process being chased ever ran.
/// # C: O(path length)
pub(crate) fn report_open_failure(owner: u64, path: &str, status: u64) {
    use core::sync::atomic::Ordering::Relaxed;
    let budget = crate::nt_file_trace::charge(REPORTED_OPEN_FAILURES_OWNER.load(Relaxed),
        REPORTED_OPEN_FAILURES.load(Relaxed), owner, MAX_REPORTED_OPEN_FAILURES);
    REPORTED_OPEN_FAILURES_OWNER.store(budget.owner, Relaxed);
    REPORTED_OPEN_FAILURES.store(budget.used, Relaxed);
    if budget.report {
        crate::wintrace::open_failure(status, path);
    }
}

/// Whether the walk that failed got as far as the last component. A lookup
/// reports one errno for "the name is not there" and for "the directory that
/// would hold it is not there"; only the second is a missing path.
/// # C: O(path length)
fn parent_resolves(path: &str) -> bool {
    let mut flags = crate::nt_path::windows_lookup_flags();
    flags.parent = true;
    crate::pathresolve::resolve_parent_at_flags(crate::pathresolve::AT_FDCWD, path, flags).is_ok()
}

/// The status for a failed lookup, distinguishing the missing name from the
/// missing path a search must keep walking past. # C: O(path length)
pub(crate) fn lookup_failure_status(path: &str, rv: i64) -> u64 {
    if rv.unsigned_abs() as i32 == Errno::Enoent.as_i32() {
        return crate::nt_file_status::missing_status(parent_resolves(path));
    }
    crate::nt_file_policy::status_from_errno(rv)
}

fn open_path(cur: &sched::Task, output: u64, desired: u32, attrs: u64, options: u32,
             sharing: u32, file_attributes: u32, disposition: CreateDisposition) -> u64 {
    // A name the kernel cannot decode is itself a failing open and must say so;
    // reporting only decodable ones leaves the worst case silent.
    let owner = cur.thread_group.leader_pid().tid as u64;
    if let Some(status) = crate::nt_condrv::open_at_root(cur, output, desired, attrs) { return inherit_on_success(cur, status, output, attrs); }
    let Some(path) = object_path_with_root(attrs, &cur.thread_group.nt_handles()) else {
        report_open_failure(owner, "<undecodable-object-name>", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    };
    if crate::nt_device_io::names_object(&path) {
        if let Some(status) = crate::nt_condrv::open_named(cur, output, desired, attrs) { return inherit_on_success(cur, status, output, attrs); }
    }
    let device = crate::nt_device_io::device_named(attrs, &path, &cur.thread_group.nt_handles());
    let status = match device {
        Some(device) => crate::nt_device_io::open(cur, output, desired, disposition.rejects_existing(), device),
        None => open_path_resolved(cur, output, desired, &path, options, sharing, file_attributes, disposition),
    };
    if status != STATUS_SUCCESS { report_open_failure(owner, &path, status); }
    inherit_on_success(cur, status, output, attrs)
}

/// Mark the handle a successful open wrote at `output` inheritable when
/// the object attributes ask for it. # C: O(1)
fn inherit_on_success(cur: &sched::Task, status: u64, output: u64, attrs: u64) -> u64 {
    use crate::nt_duplicate_policy::{HANDLE_FLAG_INHERIT, OBJ_INHERIT};
    if status != STATUS_SUCCESS { return status; }
    let attributes = read_u32_at(attrs, crate::nt_object_name::ATTRIBUTES_ATTRIBUTES).unwrap_or(0);
    if attributes & OBJ_INHERIT == 0 { return status; }
    if let Ok(raw) = read_u64(output) {
        let _ = cur.thread_group.nt_handles().set_flags(sched::nt_object::NtHandle::from_raw(raw as u32), HANDLE_FLAG_INHERIT);
    }
    status
}

fn open_path_resolved(cur: &sched::Task, output: u64, desired: u32, path: &str, options: u32,
             sharing: u32, file_attributes: u32, disposition: CreateDisposition) -> u64 {
    if sharing & !0x7 != 0 { return STATUS_INVALID_PARAMETER; }
    let delete = match crate::nt_file_policy::delete_on_close_admission(options, desired) {
        Some(delete) => delete,
        None => return STATUS_INVALID_PARAMETER,
    };
    let table = cur.thread_group.nt_handles();
    if let Some(pipe) = sched::nt_object::lookup_object(path, sched::nt_object::NtObjectType::NamedPipe) {
        return open_named_pipe(cur, output, desired, sharing, disposition, pipe);
    }
    // The access mask decides what the descriptor must allow, never whether
    // the open is permitted: a mask with no data access at all opens
    // read-only. Refusing those failed every traverse of a directory and
    // every execute-only open of a module.
    let mut flags = match crate::nt_file_policy::open_mode(desired, options, false) {
        crate::nt_file_policy::NtOpenMode::ReadOnly => vfs::OpenFlags::O_RDONLY,
        crate::nt_file_policy::NtOpenMode::ReadWrite => vfs::OpenFlags::O_RDWR,
        crate::nt_file_policy::NtOpenMode::WriteOnly => vfs::OpenFlags::O_WRONLY,
        crate::nt_file_policy::NtOpenMode::Append => vfs::OpenFlags::O_APPEND,
    };
    if options & FILE_DIRECTORY_FILE != 0 { flags |= vfs::OpenFlags::O_DIRECTORY; }
    if options & FILE_NON_DIRECTORY_FILE != 0 && path.ends_with('/') { return STATUS_INVALID_PARAMETER; }
    let lookup = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, path,
        crate::nt_path::windows_lookup_flags());
    let (resolved, created) = match lookup {
        Ok(_vp) if disposition.rejects_existing() => return STATUS_OBJECT_NAME_COLLISION,
        Ok(vp) => (vp, false),
        Err(rv) if disposition.allows_missing() && rv == -(Errno::Enoent.as_i32() as i64) => {
            let mut parent_flags = crate::nt_path::windows_lookup_flags();
            parent_flags.parent = true;
            let Ok(parent) = crate::pathresolve::resolve_parent_at_flags(crate::pathresolve::AT_FDCWD, path, parent_flags) else {
                return crate::nt_file_status::STATUS_OBJECT_PATH_NOT_FOUND;
            };
            let Some(name) = parent.last_component.clone() else { return STATUS_INVALID_PARAMETER; };
            let ctx = vfs::CreateCtx { idmap: &vfs::IDENTITY, cred: &crate::pathresolve::current_cred(), umask: cur.umask() as u16 };
            let mode = crate::nt_file_policy::creation_mode(file_attributes,
                options & FILE_DIRECTORY_FILE != 0);
            // A directory create goes through the one mkdir owner, exactly as
            // mkdirat(2) does; the regular-file create made a zero-length file
            // under the directory's name.
            let made = match crate::nt_file_policy::create_node(options) {
                crate::nt_file_policy::NtCreateNode::Directory => vfs::vfs_mkdir_at(&parent, &name, mode, &ctx)
                    .map(|(inode, dentry)| (inode, dentry, true)),
                crate::nt_file_policy::NtCreateNode::File =>
                    vfs::vfs_open_create_at(&parent, &name, mode, &ctx, disposition.rejects_existing()),
            };
            match made {
                Ok((inode, dentry, was_created)) => {
                    (parent.with_dentry(dentry, inode, None), was_created)
                }
                Err(error) => return crate::nt_file_policy::status_from_errno(-(error as i64)),
            }
        }
        Err(rv) => return lookup_failure_status(path, rv),
    };
    // A name that turns out to be a directory is opened read-only even when
    // write access was asked for; the reference reaches the same result by
    // retrying the failed writable open.
    let is_directory = resolved.inode().file_type() == vfs::FileType::Directory;
    // The directory options are answered from what the name turned out to be,
    // never from its spelling.
    if let Some(status) = crate::nt_file_status::directory_option_status(options, is_directory) { return status; }
    if is_directory {
        let directory = flags & vfs::OpenFlags::O_DIRECTORY;
        if crate::nt_file_policy::open_mode(desired, options, true) == crate::nt_file_policy::NtOpenMode::ReadOnly {
            flags = vfs::OpenFlags::O_RDONLY | directory;
        }
    }
    if let Some(rv) = crate::open_common::enforce_open_perm(&resolved, flags.bits(), created) {
        return crate::nt_file_policy::status_from_errno(rv);
    }
    let Some(cred) = crate::pathresolve::file_cred_for(cur) else { return STATUS_ACCESS_DENIED; };
    let Ok(file) = vfs::file::open_file_path(&resolved, flags, cred, None) else {
        return STATUS_ACCESS_DENIED;
    };
    let rollback = if created {
        sched::nt_object::NtDeleteOnClose::new(file.as_ref(), true)
    } else { None };
    let delete_state = if delete {
        if sched::nt_object::NtDeleteOnClose::new(file.as_ref(), false).is_none() { return STATUS_INVALID_PARAMETER; }
        true
    } else { false };
    let Some(share) = sched::nt_object::NtFileShare::claim(&file, desired, sharing) else {
        return STATUS_SHARING_VIOLATION;
    };
    if !created && disposition.truncates_existing() && file.inode().truncate(0).is_err() {
        return STATUS_ACCESS_DENIED;
    }
    let info = sched::nt_object::NtFileInfo::from_file(file.as_ref(), options);
    let object = table.new_file_with_share_and_delete_and_info(file, share, delete_state, info);
    let Some(handle) = table.insert(object, crate::nt_file_policy::granted_access(desired)) else {
        return STATUS_INVALID_PARAMETER;
    };
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() {
        let _ = table.close(handle);
        return STATUS_INVALID_PARAMETER;
    }
    if let Some(rollback) = rollback { rollback.set_armed(false); }
    STATUS_SUCCESS
}

fn open_named_pipe(cur: &sched::Task, output: u64, desired: u32, sharing: u32,
                   disposition: CreateDisposition, object: alloc::sync::Arc<sched::nt_object::NtObject>) -> u64 {
    if disposition.rejects_existing() || sharing & !0x7 != 0 { return STATUS_INVALID_PARAMETER; }
    let Some(pipe) = object.pipe() else { return STATUS_INVALID_HANDLE; };
    if sharing & !pipe.config().sharing != 0 { return STATUS_SHARING_VIOLATION; }
    if !pipe.connect() { return STATUS_PIPE_BUSY; }
    let table = cur.thread_group.nt_handles();
    let client = table.new_named_pipe_endpoint(pipe, sched::nt_object::NtPipeSide::Client);
    let Some(handle) = table.insert(client, crate::nt_file_policy::granted_access(desired)) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

fn io(cur: &sched::Task, addr: u64, write: bool) -> u64 {
    let request = match (read_u32(addr), read_u32_at(addr, 4), read_u64_at(addr, 8),
        read_u64_at(addr, 16), read_u32_at(addr, 24), read_u64_at(addr, 32)) {
        (Ok(handle), Ok(event), Ok(io_status), Ok(buffer), Ok(length), Ok(offset)) =>
            NtFileIoRequest { handle, event, io_status, buffer, length, offset },
        _ => return STATUS_INVALID_PARAMETER,
    };
    if request.io_status == 0 || request.buffer == 0 || request.length as usize > MAX_NT_IO {
        return STATUS_INVALID_PARAMETER;
    }
    let required = if write { FILE_WRITE_DATA } else { FILE_READ_DATA };
    let native = sched::nt_object::NtHandle::from_raw(request.handle);
    let table = cur.thread_group.nt_handles();
    let Some(object) = table.get(native, required) else {
        return if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE };
    };
    let event_status = validate_io_event(cur, request.event as u64);
    if event_status != STATUS_SUCCESS { return event_status; }
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    let mut data = vec![0u8; request.length as usize];
    let result = if write {
        if uaccess::copy_from_user(&mut data, request.buffer).is_err() { return STATUS_INVALID_PARAMETER; }
        file.write(&data).map(|n| n as u64)
    } else {
        let result = if request.offset == 0 { file.read(&mut data) } else {
            let Ok(offset) = read_u64(request.offset) else { return STATUS_INVALID_PARAMETER; };
            file.pread(&mut data, offset as i64)
        };
        if let Ok(n) = result { if uaccess::copy_to_user(request.buffer, &data[..n]).is_err() { return STATUS_INVALID_PARAMETER; } }
        result.map(|n| n as u64)
    };
    match result {
        Ok(0) => {
            write_io_status(request.io_status, STATUS_END_OF_FILE, 0);
            post_completion(&object, request.io_status, STATUS_END_OF_FILE, 0); signal_io_event(cur, request.event as u64);
            STATUS_END_OF_FILE
        }
        Ok(bytes) => {
            write_io_status(request.io_status, STATUS_SUCCESS, bytes);
            post_completion(&object, request.io_status, STATUS_SUCCESS, bytes); signal_io_event(cur, request.event as u64);
            STATUS_SUCCESS
        }
        Err(error) => {
            let status = crate::nt_file_policy::status_from_errno(-(error as i64));
            write_io_status(request.io_status, status, 0);
            post_completion(&object, request.io_status, status, 0); signal_io_event(cur, request.event as u64);
            status
        }
    }
}

pub(crate) fn write_io_status(addr: u64, status: u64, information: u64) {
    let Some(information_addr) = addr.checked_add(8) else { return; };
    let _ = uaccess::put_user_u64(addr, status);
    let _ = uaccess::put_user_u64(information_addr, information);
}

pub(crate) fn post_completion(object: &sched::nt_object::NtObject, overlapped: u64, status: u64, information: u64) {
    let Some((port, key)) = object.file_completion() else { return; };
    port.post(sched::nt_object::NtCompletionPacket { key, overlapped, status: status as u32, information });
}

fn validate_io_event(cur: &sched::Task, event: u64) -> u64 {
    if event == 0 { return STATUS_SUCCESS; }
    if event > u32::MAX as u64 { return crate::nt_file_async_policy::io_event_status(event, false, false, false); }
    let handle = sched::nt_object::NtHandle::from_raw(event as u32);
    let table = cur.thread_group.nt_handles();
    let exists = table.contains(handle);
    let is_event = table.get(handle, 0).and_then(|object| object.event()).is_some();
    let can_modify = table.get(handle, EVENT_MODIFY_STATE).and_then(|object| object.event()).is_some();
    crate::nt_file_async_policy::io_event_status(event, exists, is_event, can_modify)
}

pub(crate) fn signal_io_event(cur: &sched::Task, event: u64) {
    if event == 0 || event > u32::MAX as u64 { return; }
    let handle = sched::nt_object::NtHandle::from_raw(event as u32);
    let table = cur.thread_group.nt_handles();
    if let Some(object) = table.get(handle, EVENT_MODIFY_STATE) {
        if let Some(event) = object.event() { event.set(); }
    }
}

fn query_information(cur: &sched::Task, addr: u64) -> u64 {
    let Some(io_address) = addr.checked_add(8) else { return STATUS_INVALID_PARAMETER; };
    let Some(information_address) = addr.checked_add(16) else { return STATUS_INVALID_PARAMETER; };
    let Some(length_address) = addr.checked_add(24) else { return STATUS_INVALID_PARAMETER; };
    let Some(class_address) = addr.checked_add(28) else { return STATUS_INVALID_PARAMETER; };
    let (handle, io_status, information, length, class) = match (
        read_u32(addr), read_u64(io_address), read_u64(information_address),
        read_u32(length_address), read_u32(class_address)) {
        (Ok(handle), Ok(io_status), Ok(information), Ok(length), Ok(class)) =>
            (handle, io_status, information, length, class),
        _ => return STATUS_INVALID_PARAMETER,
    };
    query_information_values(cur, handle, io_status, information, length, class)
}

fn query_information_values(cur: &sched::Task, handle: u32, io_status: u64, information: u64, length: u32, class: u32) -> u64 {
    if io_status == 0 || information == 0 { return STATUS_INVALID_PARAMETER; }
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let table = cur.thread_group.nt_handles();
    if class == crate::nt_file_name::UNIX_NAME_INFORMATION { return crate::nt_file_name_vfs::query_unix_name(&table, native, io_status, information, length); }
    let Some(object) = table.get(native, FILE_READ_ATTRIBUTES) else {
        return if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE };
    };
    if object.condrv().is_some() { return u64::from(crate::nt_condrv::file_information()); }
    if class == FILE_PIPE_INFORMATION || class == FILE_PIPE_LOCAL_INFORMATION {
        let Some(endpoint) = object.pipe_endpoint() else { return STATUS_INVALID_HANDLE; };
        let (pipe_info, local_info) = endpoint.information();
        let needed = if class == FILE_PIPE_INFORMATION { 8 } else { 40 };
        if (length as usize) < needed { write_io_status(io_status, STATUS_INFO_LENGTH_MISMATCH, 0); return STATUS_INFO_LENGTH_MISMATCH; }
        let mut out = vec![0u8; needed];
        if class == FILE_PIPE_INFORMATION {
            out[0..4].copy_from_slice(&pipe_info[0].to_le_bytes());
            out[4..8].copy_from_slice(&pipe_info[1].to_le_bytes());
        } else {
            for (index, value) in local_info.iter().enumerate() { out[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes()); }
        }
        if uaccess::copy_to_user(information, &out).is_err() { write_io_status(io_status, STATUS_ACCESS_VIOLATION, 0); return STATUS_ACCESS_VIOLATION; }
        write_io_status(io_status, STATUS_SUCCESS, needed as u64);
        return STATUS_SUCCESS;
    }
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    if class == FILE_MODE_INFORMATION {
        if length < core::mem::size_of::<u32>() as u32 {
            write_io_status(io_status, STATUS_INFO_LENGTH_MISMATCH, 0);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let mode = object.file_info().map_or(0, |info| crate::nt_file_policy::file_mode_from_options(info.options));
        if uaccess::put_user_u32(information, mode).is_err() {
            write_io_status(io_status, STATUS_ACCESS_VIOLATION, 0);
            return STATUS_ACCESS_VIOLATION;
        }
        write_io_status(io_status, STATUS_SUCCESS, core::mem::size_of::<u32>() as u64);
        return STATUS_SUCCESS;
    }
    let info = nt_stat(file.inode());
    // Only the name classes pay for the drive scan behind the object name.
    let object_name = matches!(class, FILE_NAME_INFORMATION | FILE_ALL_INFORMATION).then(|| crate::nt_file_name_vfs::object_name(&file)).flatten();
    let name: alloc::vec::Vec<u16> = object_name.as_deref().map_or("", crate::nt_file_name::volume_relative).encode_utf16().collect();
    let Some(name_bytes) = name.len().checked_mul(2) else { return STATUS_INVALID_PARAMETER; };
    let Some(all_size) = 100usize.checked_add(name_bytes) else { return STATUS_INVALID_PARAMETER; };
    let mut out = alloc::vec::Vec::new();
    let needed = match class {
        FILE_BASIC_INFORMATION => { out.resize(BASIC_SIZE, 0); info.put_basic(&mut out); BASIC_SIZE }
        FILE_STANDARD_INFORMATION => { out.resize(STANDARD_SIZE, 0); info.put_standard(&mut out); STANDARD_SIZE }
        FILE_INTERNAL_INFORMATION => { out.resize(8, 0); put_i64(&mut out, 0, info.index as i64); 8 }
        FILE_EA_INFORMATION => { out.resize(4, 0); 4 }
        FILE_ACCESS_INFORMATION => {
            out.resize(4, 0);
            let access = table.access(native).unwrap_or(0);
            out[0..4].copy_from_slice(&access.to_ne_bytes());
            4
        }
        FILE_NAME_INFORMATION => {
            out.resize(4 + name_bytes, 0);
            out[0..4].copy_from_slice(&(name_bytes as u32).to_ne_bytes());
            for (index, unit) in name.iter().enumerate() { out[4 + index * 2..6 + index * 2].copy_from_slice(&unit.to_ne_bytes()); }
            4 + name_bytes
        }
        FILE_POSITION_INFORMATION => { out.resize(8, 0); put_i64(&mut out, 0, file.pos() as i64); 8 }
        FILE_ALIGNMENT_INFORMATION => { out.resize(4, 0); out[0..4].copy_from_slice(&1u32.to_ne_bytes()); 4 }
        FILE_END_OF_FILE_INFORMATION => { out.resize(8, 0); put_i64(&mut out, 0, info.end_of_file as i64); 8 }
        FILE_ALL_INFORMATION => {
            out.resize(all_size, 0);
            info.put_basic(&mut out[..BASIC_SIZE]);
            info.put_standard(&mut out[BASIC_SIZE..BASIC_SIZE + STANDARD_SIZE]);
            put_i64(&mut out, ALL_INTERNAL, info.index as i64);
            out[92..96].copy_from_slice(&1u32.to_ne_bytes());
            out[96..100].copy_from_slice(&(name_bytes as u32).to_ne_bytes());
            for (index, unit) in name.iter().enumerate() { out[100 + index * 2..102 + index * 2].copy_from_slice(&unit.to_ne_bytes()); }
            all_size
        }
        FILE_NETWORK_OPEN_INFORMATION => { out.resize(NETWORK_OPEN_SIZE, 0); info.put_network_open(&mut out); NETWORK_OPEN_SIZE }
        FILE_ATTRIBUTE_TAG_INFORMATION => { out.resize(8, 0); out[0..4].copy_from_slice(&info.attributes.to_ne_bytes()); 8 }
        _ => return STATUS_INVALID_PARAMETER,
    };
    let (needed, status) = match class {
        FILE_NAME_INFORMATION | FILE_ALL_INFORMATION => {
            let (minimum, header) = if class == FILE_NAME_INFORMATION { (FILE_NAME_INFORMATION_MIN, 4) } else { (FILE_ALL_INFORMATION_MIN, 100) };
            match crate::nt_file_name::fit_name(length as usize, minimum, header, name_bytes) {
                crate::nt_file_name::NameFit::LengthMismatch => (usize::MAX, STATUS_INFO_LENGTH_MISMATCH),
                crate::nt_file_name::NameFit::Overflow { copied } => (header + copied, STATUS_BUFFER_OVERFLOW),
                crate::nt_file_name::NameFit::Complete => (needed, STATUS_SUCCESS),
            }
        }
        _ if (length as usize) < needed => (usize::MAX, STATUS_INFO_LENGTH_MISMATCH),
        _ => (needed, STATUS_SUCCESS),
    };
    if status == STATUS_INFO_LENGTH_MISMATCH {
        write_io_status(io_status, STATUS_INFO_LENGTH_MISMATCH, 0);
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if uaccess::copy_to_user(information, &out[..needed]).is_err() {
        write_io_status(io_status, STATUS_ACCESS_VIOLATION, 0);
        return STATUS_ACCESS_VIOLATION;
    }
    write_io_status(io_status, status, needed as u64);
    status
}

fn set_information(cur: &sched::Task, addr: u64) -> u64 {
    let Some(io_address) = addr.checked_add(8) else { return STATUS_INVALID_PARAMETER; };
    let Some(information_address) = addr.checked_add(16) else { return STATUS_INVALID_PARAMETER; };
    let Some(length_address) = addr.checked_add(24) else { return STATUS_INVALID_PARAMETER; };
    let Some(class_address) = addr.checked_add(28) else { return STATUS_INVALID_PARAMETER; };
    let (handle, io_status, information, length, class) = match (
        read_u32(addr), read_u64(io_address), read_u64(information_address),
        read_u32(length_address), read_u32(class_address)) {
        (Ok(handle), Ok(io_status), Ok(information), Ok(length), Ok(class)) =>
            (handle, io_status, information, length, class),
        _ => return STATUS_INVALID_PARAMETER,
    };
    set_information_values(cur, handle, io_status, information, length, class)
}

fn set_information_values(cur: &sched::Task, handle: u32, io_status: u64, information: u64, length: u32, class: u32) -> u64 {
    if io_status == 0 || information == 0 { return STATUS_INVALID_PARAMETER; }
    if class == FILE_DISPOSITION_INFORMATION {
        if !crate::nt_file_policy::disposition_information_valid(length) { return STATUS_INVALID_PARAMETER; }
    } else if length < 8 { return STATUS_INVALID_PARAMETER; }
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let table = cur.thread_group.nt_handles();
    let required = crate::nt_file_policy::set_information_access(class);
    let Some(object) = table.get(native, required) else {
        return if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE };
    };
    if class == FILE_PIPE_INFORMATION {
        if length < 8 { return STATUS_INVALID_PARAMETER; }
        let Some(endpoint) = object.pipe_endpoint() else { return STATUS_INVALID_HANDLE; };
        let Ok(read_mode) = read_u32(information) else { return STATUS_INVALID_PARAMETER; };
        let Ok(completion_mode) = read_u32_at(information, 4) else { return STATUS_INVALID_PARAMETER; };
        if !endpoint.set_modes(read_mode, completion_mode) { return STATUS_INVALID_PARAMETER; }
        write_io_status(io_status, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    if class == FILE_BASIC_INFORMATION {
        if length < 40 { return STATUS_INVALID_PARAMETER; }
        let Ok(creation) = read_u64(information) else { return STATUS_INVALID_PARAMETER; };
        let Ok(atime) = read_u64_at(information, 8) else { return STATUS_INVALID_PARAMETER; };
        let Ok(mtime) = read_u64_at(information, 16) else { return STATUS_INVALID_PARAMETER; };
        let Ok(change) = read_u64_at(information, 24) else { return STATUS_INVALID_PARAMETER; };
        let Ok(attributes) = read_u32_at(information, 32) else { return STATUS_INVALID_PARAMETER; };
        if crate::nt_file_policy::file_basic_unsupported_fields(creation as i64, change as i64) {
            return STATUS_NOT_SUPPORTED;
        }
        let is_directory = file.inode().file_type() == vfs::FileType::Directory;
        let Some(windows_attributes) = vfs::WindowsFileAttributes::from_raw(attributes, is_directory)
            .or_else(|| (attributes == 0).then(|| vfs::WindowsFileAttributes::initial(is_directory, false))) else {
            return STATUS_INVALID_PARAMETER;
        };
        if attributes != 0 { file.inode().set_windows_attributes(windows_attributes); }
        let mut ia = vfs::Iattr { ctime: vfs::Timespec64::ZERO, ..Default::default() };
        if let Some(value) = crate::nt_file_policy::filetime_to_timespec(atime as i64) {
            ia.valid |= vfs::ATTR_ATIME | vfs::ATTR_ATIME_SET; ia.atime = value;
        }
        if let Some(value) = crate::nt_file_policy::filetime_to_timespec(mtime as i64) {
            ia.valid |= vfs::ATTR_MTIME | vfs::ATTR_MTIME_SET; ia.mtime = value;
        }
        if ia.valid != 0 {
            let cred = crate::pathresolve::current_cred();
            if vfs::notify_change_path(&vfs::VfsPath::from_file(&file), &mut ia, &cred,
                                      vfs::inode_times::realtime_now_ns()).is_err() {
                return STATUS_ACCESS_DENIED;
            }
        }
        write_io_status(io_status, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    if class == FILE_RENAME_INFORMATION { return set_rename_information(file.as_ref(), information, length, io_status); }
    if class == FILE_DISPOSITION_INFORMATION {
        let mut value = [0u8; 1];
        if uaccess::copy_from_user(&mut value, information).is_err() { return STATUS_INVALID_PARAMETER; }
        let Some(state) = object.delete_on_close() else { return STATUS_INVALID_PARAMETER; };
        state.set_armed(crate::nt_file_policy::disposition_requests_delete(value[0]));
        write_io_status(io_status, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    let Ok(value) = read_u64(information) else { return STATUS_INVALID_PARAMETER; };
    let result = match class {
        FILE_POSITION_INFORMATION => { file.set_pos(value); Ok(()) }
        FILE_END_OF_FILE_INFORMATION => file.inode().truncate(value).map_err(|_| ()),
        _ => return STATUS_INVALID_PARAMETER,
    };
    match result {
        Ok(()) => { write_io_status(io_status, STATUS_SUCCESS, 0); STATUS_SUCCESS }
        Err(()) => { write_io_status(io_status, STATUS_ACCESS_DENIED, 0); STATUS_ACCESS_DENIED }
    }
}

fn set_rename_information(file: &vfs::File, information: u64, length: u32, io_status: u64) -> u64 {
    const RENAME_HEADER_BYTES: usize = 20;
    let length = length as usize;
    if length < RENAME_HEADER_BYTES { return STATUS_INVALID_PARAMETER; }
    let Ok(replace) = read_u32(information) else { return STATUS_INVALID_PARAMETER; };
    let Ok(root) = read_u64_at(information, 8) else { return STATUS_INVALID_PARAMETER; };
    let Ok(name_len) = read_u32_at(information, 16) else { return STATUS_INVALID_PARAMETER; };
    let name_len = name_len as usize;
    if replace > 1 || root != 0 || name_len == 0 || name_len & 1 != 0
        || name_len > length - RENAME_HEADER_BYTES || name_len > 32766 { return STATUS_INVALID_PARAMETER; }
    let mut bytes = vec![0u8; name_len];
    let Some(name_address) = information.checked_add(RENAME_HEADER_BYTES as u64) else { return STATUS_INVALID_PARAMETER; };
    if uaccess::copy_from_user(&mut bytes, name_address).is_err() { return STATUS_INVALID_PARAMETER; }
    let Some(raw_target) = utf16_string(&bytes) else { return STATUS_INVALID_PARAMETER; };
    let Some(target) = crate::nt_path::normalize_path(&raw_target) else { return STATUS_INVALID_PARAMETER; };
    let source = vfs::path_from_bytes(&file.dentry().absolute_path());
    let flags = if replace == 0 { vfs::namei::RENAME_NOREPLACE } else { 0 };
    let status = crate::s082_rename::rename_kernel_paths(&source, &target, flags);
    if status == 0 {
        write_io_status(io_status, STATUS_SUCCESS, 0);
        STATUS_SUCCESS
    } else { crate::nt_file_policy::status_from_errno(status) }
}

fn query_directory(cur: &sched::Task, addr: u64) -> u64 {
    let (handle, io_status, information, length, class) = match (
        read_u32(addr), read_u64_at(addr, 8), read_u64_at(addr, 16),
        read_u32_at(addr, 24), read_u32_at(addr, 28)) {
        (Ok(handle), Ok(io_status), Ok(information), Ok(length), Ok(class)) =>
            (handle, io_status, information, length, class),
        _ => return STATUS_INVALID_PARAMETER,
    };
    query_directory_values(cur, handle, io_status, information, length, class, (None, false, false))
}

/// `search` = (`FileName` filter, `ReturnSingleEntry`, `RestartScan`); the
/// filter's lifetime is decided by `nt_dir_query::plan`.
fn query_directory_values(cur: &sched::Task, handle: u32, io_status: u64, information: u64, length: u32, class: u32,
                          search: (Option<alloc::vec::Vec<u16>>, bool, bool)) -> u64 {
    if io_status == 0 || information == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(layout) = crate::nt_file_policy::directory_info_layout(class) else { return STATUS_INVALID_INFO_CLASS; };
    // FILE_NAMES_INFORMATION has a fixed 12-byte header.  NT validates the
    // caller's buffer contract before touching the directory cursor; doing
    // this here also prevents a zero-sized emitter from being mistaken for an
    // exhausted directory.
    if length < layout.header as u32 {
        write_io_status(io_status, STATUS_INFO_LENGTH_MISMATCH, 0);
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let table = cur.thread_group.nt_handles();
    let Some(object) = table.get(native, FILE_LIST_DIRECTORY) else {
        return if table.contains(native) { STATUS_ACCESS_DENIED } else { STATUS_INVALID_HANDLE };
    };
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    if file.inode().file_type() != vfs::FileType::Directory { return STATUS_INVALID_PARAMETER; }
    let parent_ino = file.dentry().parent().and_then(|d| d.inode()).map(|i| i.ino())
        .unwrap_or_else(|| file.inode().ino());
    let plan = crate::nt_dir_query::plan(object.dir_query_mask(), search.0, search.2);
    object.set_dir_query_mask(plan.mask.clone());
    if plan.rewind { file.set_pos(0); }
    let mut emitter = NameEmitter::new(length as usize, layout, plan.mask, search.1);
    let (result, next_pos) = vfs::readdir_dots(file.as_ref(), file.inode().ino(), parent_ino,
        file.pos(), &mut emitter);
    if result.is_err() { return STATUS_INVALID_PARAMETER; }
    if emitter.bytes.is_empty() {
        // A directory with entries and a buffer too small for the first
        // record is not exhausted.  Wine preserves the NT distinction here:
        // callers grow the buffer on STATUS_BUFFER_TOO_SMALL, while
        // STATUS_NO_MORE_FILES terminates enumeration.
        if emitter.attempted {
            write_io_status(io_status, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        // Entries the filter rejected were consumed: the cursor moves past them.
        file.set_pos(next_pos);
        let status = crate::nt_dir_query::empty_status(plan.fresh);
        write_io_status(io_status, status, 0);
        return status;
    }
    file.set_pos(next_pos);
    fill_directory_stats(file.as_ref(), &mut emitter);
    if uaccess::copy_to_user(information, &emitter.bytes).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    write_io_status(io_status, STATUS_SUCCESS, emitter.bytes.len() as u64);
    STATUS_SUCCESS
}

struct NameEmitter {
    bytes: alloc::vec::Vec<u8>,
    capacity: usize,
    last: Option<usize>,
    attempted: bool,
    layout: crate::nt_file_policy::DirectoryInfoLayout,
    mask: Option<alloc::vec::Vec<u16>>,
    single: bool,
    /// (record offset, entry name) awaiting stat fields once the directory
    /// walk has returned and released the directory.
    pending: alloc::vec::Vec<(usize, String)>,
}

impl NameEmitter {
    fn new(capacity: usize, layout: crate::nt_file_policy::DirectoryInfoLayout,
           mask: Option<alloc::vec::Vec<u16>>, single: bool) -> Self {
        Self { bytes: alloc::vec::Vec::new(), capacity, last: None, attempted: false, layout, mask, single,
            pending: alloc::vec::Vec::new() }
    }
}

impl vfs::DirEmit for NameEmitter {
    fn emit(&mut self, name: &str, _ino: u64, _kind: vfs::FileType, _next_pos: u64) -> bool {
        // A filtered-out entry is consumed; after a single requested entry the
        // next one stays for the following query.
        if !crate::nt_dir_query::admits(self.mask.as_deref(), name) { return true; }
        if self.single && self.last.is_some() { return false; }
        self.attempted = true;
        let utf16: alloc::vec::Vec<u16> = name.encode_utf16().collect();
        let Some(name_bytes) = utf16.len().checked_mul(2) else { return false; };
        let Some(record_len) = self.layout.header.checked_add(name_bytes) else {
            return false;
        };
        let Some(aligned) = record_len.checked_add(7).map(|value| value & !7) else { return false; };
        let Some(remaining) = self.capacity.checked_sub(self.bytes.len()) else { return false; };
        if aligned > remaining { return false; }
        let offset = self.bytes.len();
        if let Some(last) = self.last {
            let delta = (offset - last) as u32;
            self.bytes[last..last + 4].copy_from_slice(&delta.to_ne_bytes());
        }
        let Some(end) = offset.checked_add(aligned) else { return false; };
        self.bytes.resize(end, 0);
        self.bytes[offset + 4..offset + 8].copy_from_slice(&0u32.to_ne_bytes());
        let name_length_end = self.layout.name_length + 4;
        self.bytes[offset + self.layout.name_length..offset + name_length_end].copy_from_slice(&(name_bytes as u32).to_ne_bytes());
        // Every class but FileNamesInformation carries the stat fields.
        if self.layout.attributes.is_some() { self.pending.push((offset, String::from(name))); }
        for (index, unit) in utf16.iter().enumerate() {
            let start = offset + self.layout.name + index * 2;
            self.bytes[start..start + 2].copy_from_slice(&unit.to_ne_bytes());
        }
        self.last = Some(offset);
        true
    }
}

/// Fill each emitted record's stat fields from its entry, stat'ed as an NT
/// open of that name would be: a final symlink is followed, and a dangling
/// one reports the link itself. # C: O(entries × dir-lookup)
fn fill_directory_stats(dir: &vfs::File, emitter: &mut NameEmitter) {
    let base = vfs::VfsPath::from_file(dir);
    let dir_dev = vfs::generic_fillattr(dir.inode(), &vfs::IDENTITY).dev;
    for (offset, name) in core::mem::take(&mut emitter.pending) {
        let Ok(entry) = crate::pathresolve::resolve_entry(&base, &name, true)
            .or_else(|_| crate::pathresolve::resolve_entry(&base, &name, false)) else { continue; };
        let stat = vfs::generic_fillattr(entry.inode(), &vfs::IDENTITY);
        crate::nt_file_info::NtFileStat::entry(&stat, entry.inode().windows_attributes().raw(), dir_dev)
            .put_directory(&mut emitter.bytes[offset..], emitter.layout.file_id);
    }
}

fn put_i64(out: &mut [u8], offset: usize, value: i64) {
    out[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
}

/// The one stat source for every NT information record of `inode`. # C: O(1)
fn nt_stat(inode: &vfs::Inode) -> crate::nt_file_info::NtFileStat {
    crate::nt_file_info::NtFileStat::new(&vfs::generic_fillattr(inode, &vfs::IDENTITY), inode.windows_attributes().raw())
}

fn object_path(attrs: u64) -> Option<String> {
    use crate::nt_object_name as record;
    if !record::attributes_declare_a_name(read_u32_at(attrs, record::ATTRIBUTES_LENGTH).ok()?)
        || read_u64_at(attrs, record::ATTRIBUTES_ROOT_DIRECTORY).ok()? != 0 { return None; }
    let (_, path) = object_name(attrs)?;
    crate::nt_path::normalize_absolute_path(&path)
}

fn object_path_with_root(attrs: u64, table: &sched::nt_object::NtHandleTable) -> Option<String> {
    if !crate::nt_object_name::attributes_declare_a_name(read_u32_at(attrs, crate::nt_object_name::ATTRIBUTES_LENGTH).ok()?) { return None; }
    let root = read_u64_at(attrs, crate::nt_object_name::ATTRIBUTES_ROOT_DIRECTORY).ok()?;
    let (_, raw) = object_name(attrs)?;
    let path = crate::nt_path::normalize_path(&crate::nt_file_name_vfs::drive_spelling(raw))?;
    if path.starts_with('/') { return Some(path); }
    if root == 0 { return None; }
    if root > u32::MAX as u64 { return None; }
    let object = table.get(sched::nt_object::NtHandle::from_raw(root as u32), 0)?;
    let file = object.file()?;
    if file.inode().file_type() != vfs::FileType::Directory { return None; }
    let base = String::from_utf8(file.dentry().absolute_path()).ok()?;
    crate::nt_path::resolve_object_path(Some(&base), &path)
}

fn object_name(attrs: u64) -> Option<(u64, String)> {
    use crate::nt_object_name as record;
    let name = read_u64_at(attrs, record::ATTRIBUTES_OBJECT_NAME).ok()?;
    if name == 0 { return None; }
    // The count is 16 bits wide and the buffer capacity sits beside it, so a
    // wider read reports a length no name can have and refuses every name a
    // native caller produces.
    let len = record::name_bytes(read_u16_at(name, record::NAME_LENGTH).ok()?)?;
    let buffer = read_u64_at(name, record::NAME_BUFFER).ok()?;
    let mut bytes = vec![0u8; len];
    uaccess::copy_from_user(&mut bytes, buffer).ok()?;
    let path = utf16_string(&bytes)?;
    Some((read_u64_at(attrs, record::ATTRIBUTES_ROOT_DIRECTORY).ok()?, path))
}

fn utf16_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() & 1 != 0 { return None; }
    let units = bytes.chunks_exact(2)
        .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
        .collect::<alloc::vec::Vec<_>>();
    crate::nt_path::decode_utf16(&units)
}
