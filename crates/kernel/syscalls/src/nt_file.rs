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
const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
const STATUS_OBJECT_NAME_COLLISION: u64 = 0xc000_0035;
const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
const STATUS_CANNOT_DELETE: u64 = 0xc000_0121;
const STATUS_SHARING_VIOLATION: u64 = 0xc000_0043;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_EAS_NOT_SUPPORTED: u64 = 0xc000_004f;
const STATUS_NO_EAS_ON_FILE: u64 = 0xc000_0052;
const STATUS_NOT_FOUND: u64 = 0xc000_0225;
const STATUS_END_OF_FILE: u64 = 0xc000_0011;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_READ_EA: u32 = 0x0008;
const FILE_WRITE_EA: u32 = 0x0010;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
pub(crate) const FILE_DIRECTORY_FILE: u32 = 0x1;
/// The reserved byte offset that asks a read or write to use the file's own
/// position rather than an absolute one.
const MAX_NT_IO: usize = 16 * 1024 * 1024;
const FILE_BASIC_INFORMATION: u32 = 4;
const FILE_STANDARD_INFORMATION: u32 = 5;
const FILE_POSITION_INFORMATION: u32 = 14;
const FILE_VALID_DATA_LENGTH_INFORMATION: u32 = 39;
const FILE_IO_PRIORITY_HINT_INFORMATION: u32 = 43;
const FILE_END_OF_FILE_INFORMATION: u32 = 20;
const FILE_INTERNAL_INFORMATION: u32 = 6;
const FILE_ID_INFORMATION: u32 = 59;
const FILE_STAT_INFORMATION: u32 = 68;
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
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
const FILE_OPENED: u64 = 1;
const FILE_CREATED: u64 = 2;
const FILE_OVERWRITTEN: u64 = 3;
const FILE_SUPERSEDED: u64 = 0;
const FSCTL_GET_OBJECT_ID: u32 = 0x0009_009c;
const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00a4;
const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00a8;
const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00ac;
const IO_REPARSE_TAG_DIRECTORY: u32 = 0x1000_0000;
const STATUS_INVALID_USER_BUFFER: u64 = 0xc000_00e8;
const STATUS_NOT_A_REPARSE_POINT: u64 = 0xc000_0275;
const STATUS_DIRECTORY_NOT_EMPTY: u64 = 0xc000_0101;
const STATUS_INVALID_BUFFER_SIZE: u64 = 0xc000_0206;
const STATUS_IO_REPARSE_TAG_INVALID: u64 = 0xc000_0276;
const STATUS_IO_REPARSE_TAG_MISMATCH: u64 = 0xc000_0277;
const STATUS_IO_REPARSE_DATA_INVALID: u64 = 0xc000_0278;
const REPARSE_DATA_BUFFER_SIZE: u64 = 24;
const REPARSE_GUID_DATA_BUFFER_MIN: u64 = 28;
const EVENT_MODIFY_STATE: u32 = 0x0002;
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
        NtFileCall::QueryAttributes { attributes, information } => crate::nt_file_attributes::query(cur, attributes.as_u64(), information.as_u64(), false),
        NtFileCall::QueryFullAttributes { attributes, information } => crate::nt_file_attributes::query(cur, attributes.as_u64(), information.as_u64(), true),
        NtFileCall::Create { request } => open_create(cur, request.as_u64()),
        NtFileCall::Open { request } => open_existing(cur, request.as_u64(), false),
        NtFileCall::Read { request } => io(cur, request.as_u64(), false),
        NtFileCall::Write { request } => io(cur, request.as_u64(), true),
        NtFileCall::QueryInformation { request } => query_information(cur, request.as_u64()),
        NtFileCall::QueryVolumeInformation { handle, io_status, information, length, information_class } =>
            crate::nt_file_volume::query(cur, handle, io_status.as_u64(), information.as_u64(), length, information_class),
        NtFileCall::SetVolumeInformation { handle, io_status, information, length, information_class } =>
            crate::nt_file_volume::set(cur, handle, io_status.as_u64(), information.as_u64(), length, information_class),
        NtFileCall::SetInformation { request } => set_information(cur, request.as_u64()),
        NtFileCall::QueryDirectory { request } => query_directory(cur, request.as_u64()),
        // The two lock services are claimed by the native Windows-convention
        // path above; a request-block form of them has no caller and must not
        // become a second decode of the same arguments.
        NtFileCall::Lock { .. } | NtFileCall::Unlock { .. } => STATUS_INVALID_PARAMETER,
        NtFileCall::Cancel { handle, io_status } => cancel(cur, handle, false, None, io_status.as_u64()),
        NtFileCall::CancelEx { handle, io, io_status } => cancel(cur, handle, true, io.map(|ptr| ptr.as_u64()), io_status.as_u64()),
        NtFileCall::CancelSynchronous { handle, io, io_status } => cancel_synchronous(cur, handle, io.map(|ptr| ptr.as_u64()), io_status.as_u64()),
        NtFileCall::Flush { handle, io_status } => flush(cur, handle, io_status.as_u64()),
        // The extended record is admitted at this boundary; the canonical
        // flush owner performs the same file completion and status writeback.
        NtFileCall::FlushEx { handle, flags: _, params: _, size: _, io_status } =>
            flush(cur, handle, io_status.as_u64()),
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
        NtService::NtCreateNamedPipeFile => Some(crate::nt_pipe::create(call)),
        NtService::CreateMailslotFile => Some(crate::nt_mailslot::create(call)),
        NtService::FsControlFile => Some(filesystem_control(call)),
        NtService::CreateFile => Some(native_create(call)),
        NtService::OpenFile => Some(native_open(call)),
        NtService::NtDeleteFile => Some(native_delete_file(call)),
        NtService::ReadFile => Some(native_io(call, false)),
        NtService::WriteFile => Some(native_io(call, true)),
        NtService::QueryInformationFile => Some(native_query_information(call)),
        NtService::NtQueryVolumeInformationFile => Some(native_query_volume_information(call)),
        NtService::NtSetVolumeInformationFile => Some(native_set_volume_information(call)),
        NtService::SetInformationFile => Some(native_set_information(call)),
        NtService::QueryDirectoryFile => Some(native_query_directory(call)),
        NtService::NtQueryEaFile => Some(native_query_ea(call)),
        NtService::NtSetEaFile => Some(native_set_ea(call)),
        _ => None,
    }
}

/// `NtQueryEaFile` for files without an EA stream. Empty EA queries still
/// clear the supplied output buffer, while invalid handles leave every caller
/// buffer untouched. # C: O(bytes)
fn native_query_ea(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(ea_list_length) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(ea_index) = crate::nt_dispatch::stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
    let Some(restart_scan) = crate::nt_dispatch::stack_argument(8) else { return STATUS_INVALID_PARAMETER; };
    let _ = (call.args.a4, call.args.a5, ea_list_length, ea_index, restart_scan);
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
    if native == sched::nt_object::NtHandle::invalid() {
        return crate::nt_file_status::STATUS_OBJECT_TYPE_MISMATCH;
    }
    let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::File), FILE_READ_EA) {
        Ok(object) => object,
        Err(error) => return u64::from(error.status()),
    };
    if object.file().is_none() { return crate::nt_file_status::STATUS_OBJECT_TYPE_MISMATCH; }
    let length = call.args.a3 as usize;
    if length > MAX_NT_IO { return STATUS_INVALID_PARAMETER; }
    if length != 0 {
        let zeros = vec![0u8; length];
        if call.args.a2 == 0 || uaccess::copy_to_user(call.args.a2, &zeros).is_err() {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    STATUS_NO_EAS_ON_FILE
}

/// EA writes are not backed by the current VFS contract yet, but they now
/// reach the file-object admission path and report the native refusal instead
/// of being mistaken for an unknown NT service. # C: O(1)
fn native_set_ea(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
    let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::File), FILE_WRITE_EA) {
        Ok(object) => object,
        Err(error) => return u64::from(error.status()),
    };
    if object.file().is_none() { return crate::nt_file_status::STATUS_OBJECT_TYPE_MISMATCH; }
    STATUS_EAS_NOT_SUPPORTED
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
    read_hive_bytes(&file, length)
}

/// Read a registry hive from an open file, from its start. # C: O(file bytes)
pub(crate) fn read_registry_hive_file(file: &vfs::File) -> Result<alloc::vec::Vec<u8>, u64> {
    let stat = vfs::generic_fillattr(file.inode(), &vfs::IDENTITY);
    let length = usize::try_from(stat.size).map_err(|_| STATUS_INVALID_PARAMETER)?;
    if length == 0 || length > REGISTRY_HIVE_MAX_BYTES { return Err(STATUS_INVALID_PARAMETER); }
    read_hive_bytes(file, length)
}

fn read_hive_bytes(file: &vfs::File, length: usize) -> Result<alloc::vec::Vec<u8>, u64> {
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

pub(crate) fn filesystem_control(call: NtCall) -> u64 {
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
    let object = match table.get_checked(handle, None, crate::nt_file_policy::ioctl_access(request.code)) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let event_status = validate_io_event(cur, request.event);
    if event_status != STATUS_SUCCESS { return event_status; }
    reset_io_event(cur, request.event);
    let code = request.code;
    let (input, output) = (request.input, request.output);
    let input_length = u64::from(request.input_length);
    let output_length = u64::from(request.output_length);
    let report = crate::nt_io_report::IoReport { event: request.event, apc: call.args.a2,
        apc_context: request.apc_context, io_status: call.args.a4, buffer: 0 };
    if code == FSCTL_SET_REPARSE_POINT || code == FSCTL_DELETE_REPARSE_POINT {
        let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
        if code == FSCTL_DELETE_REPARSE_POINT {
            if input == 0 || input_length == 0 { return STATUS_INVALID_BUFFER_SIZE; }
            if input_length != REPARSE_DATA_BUFFER_SIZE { return STATUS_IO_REPARSE_DATA_INVALID; }
            let mut delete_data = [0u8; 8];
            if uaccess::copy_from_user(&mut delete_data, input).is_err() { return STATUS_INVALID_PARAMETER; }
            let tag = u32::from_le_bytes(delete_data[0..4].try_into().unwrap_or([0; 4]));
            let length = u16::from_le_bytes(delete_data[4..6].try_into().unwrap_or([0; 2]));
            if length != 0 { return STATUS_IO_REPARSE_DATA_INVALID; }
            if tag == 0 { return STATUS_IO_REPARSE_TAG_INVALID; }
            let current = file.inode().reparse_tag();
            if current == 0 { return STATUS_NOT_A_REPARSE_POINT; }
            if tag != current { return STATUS_IO_REPARSE_TAG_MISMATCH; }
            file.inode().set_reparse_tag(0);
            file.inode().set_reparse_data(alloc::vec::Vec::new());
            return STATUS_SUCCESS;
        }
        let Ok(input_len) = usize::try_from(input_length) else { return STATUS_INVALID_PARAMETER; };
        let mut data = alloc::vec::Vec::new();
        if data.try_reserve_exact(input_len).is_err() { return STATUS_INVALID_PARAMETER; }
        data.resize(input_len, 0);
        if input_len != 0 && uaccess::copy_from_user(&mut data, input).is_err() { return STATUS_INVALID_PARAMETER; }
        if data.len() < 8 { return STATUS_INVALID_PARAMETER; }
        let tag = u32::from_le_bytes(data[0..4].try_into().unwrap_or([0; 4]));
        let length = u16::from_le_bytes(data[4..6].try_into().unwrap_or([0; 2])) as usize;
        let header: usize = if tag & 0x8000_0000 != 0 { 8 } else { 24 };
        if header.checked_add(length) != Some(data.len()) { return STATUS_INVALID_PARAMETER; }
        // A populated directory may carry a custom tag only when the tag
        // explicitly carries the directory bit. This distinguishes the
        // native 0xbeef file-style tag from 0x1000beef's directory tag.
        if tag & IO_REPARSE_TAG_DIRECTORY == 0
            && file.inode().file_type() == vfs::FileType::Directory
            && !file.inode().directory_is_empty() {
            return STATUS_DIRECTORY_NOT_EMPTY;
        }
        file.inode().set_reparse_tag(tag);
        file.inode().set_reparse_data(data);
        return STATUS_SUCCESS;
    }
    if code == FSCTL_GET_REPARSE_POINT {
        let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
        if output == 0 || output_length == 0 { return STATUS_INVALID_USER_BUFFER; }
        if file.inode().reparse_tag() == 0 { return STATUS_NOT_A_REPARSE_POINT; }
        let data = file.inode().reparse_data();
        if data.len() < 24 { return STATUS_NOT_A_REPARSE_POINT; }
        if output_length < REPARSE_GUID_DATA_BUFFER_MIN { return STATUS_BUFFER_TOO_SMALL; }
        let copied = core::cmp::min(output_length as usize, data.len());
        if uaccess::copy_to_user(output, &data[..copied]).is_err() { return STATUS_ACCESS_VIOLATION; }
        let status = if copied < data.len() { STATUS_BUFFER_OVERFLOW } else { STATUS_SUCCESS };
        if uaccess::put_user_u64(request.io_status, status).is_err()
            || put_io_status_information(request.io_status, copied as u64).is_err() {
            return STATUS_ACCESS_VIOLATION;
        }
        return status;
    }
    // A driver-owned device answers every file-system control itself.
    if object.device_file().is_some() {
        return crate::nt_driver_io::control(cur, &object, code, input, input_length as usize, output, output_length as usize, report);
    }
    if code == FSCTL_GET_OBJECT_ID {
        return file_object_id(&object, call.args.a4, output, output_length);
    }
    crate::nt_pipe::fs_control(cur, &object, code, report, input, input_length as usize, output, output_length as usize)
        .unwrap_or(STATUS_INVALID_HANDLE)
}

/// `NtDeviceIoControlFile` uses the same filesystem-control codes for a file
/// handle as `NtFsControlFile`; the device dispatcher asks this owner before
/// falling back to pipe/device controls. # C: O(1)
pub(crate) fn owns_filesystem_control(code: u32) -> bool {
    matches!(code, FSCTL_GET_OBJECT_ID | FSCTL_SET_REPARSE_POINT
        | FSCTL_GET_REPARSE_POINT | FSCTL_DELETE_REPARSE_POINT)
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
    if let Err(status) = crate::nt_named_object::clear_handle(request.handle_out) { return status; }
    let Some(disposition) = CreateDisposition::decode(request.disposition) else { return STATUS_INVALID_PARAMETER; };
    let status = open_path(cur, request.handle_out, request.desired, request.attributes,
        request.options, request.share, request.file_attributes, disposition, request.io_status);
    if request.io_status != 0 {
        let _ = uaccess::put_user_u64(request.io_status, status);
        if status != STATUS_SUCCESS { let _ = put_io_status_information(request.io_status, 0); }
    }
    status
}

fn native_open(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_args::native_open(args) else { return STATUS_INVALID_PARAMETER; };
    if let Err(status) = crate::nt_named_object::clear_handle(request.handle_out) { return status; }
    let status = open_path(cur, request.handle_out, request.desired, request.attributes,
        request.options, request.share, 0, CreateDisposition::Open, request.io_status);
    if request.io_status != 0 {
        let _ = uaccess::put_user_u64(request.io_status, status);
        if status != STATUS_SUCCESS { let _ = put_io_status_information(request.io_status, 0); }
    }
    status
}

fn native_delete_file(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(path) = object_path_with_root(call.args.a0, &cur.thread_group.nt_handles()) else {
        return STATUS_INVALID_PARAMETER;
    };
    // NtDeleteFile follows a name-surrogate reparse before removing the
    // resulting target. This differs from a delete-on-close handle opened
    // with FILE_OPEN_REPARSE_POINT, which intentionally owns the link.
    let path = match crate::nt_reparse_path::resolve(&cur, &path, 0) {
        Ok(path) => path,
        Err(status) => return status,
    };
    let Ok(target) = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path,
        crate::nt_path::windows_lookup_flags()) else {
        return crate::nt_file_status::STATUS_OBJECT_PATH_NOT_FOUND;
    };
    let rv = if target.inode().file_type() == vfs::FileType::Directory {
        let rv = crate::s084_rmdir::do_rmdir_at(crate::pathresolve::AT_FDCWD, &path);
        if rv == -(Errno::Enotempty.as_i32() as i64) { 0 } else { rv }
    } else {
        crate::s087_unlink::unlink_at(crate::pathresolve::AT_FDCWD, &path)
    };
    if rv == 0 { STATUS_SUCCESS } else { crate::nt_file_policy::status_from_errno(rv) }
}

fn native_io(call: NtCall, write: bool) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(length) = crate::nt_dispatch::stack_argument(6) else { return STATUS_INVALID_PARAMETER; };
    let Some(offset_ptr) = crate::nt_dispatch::stack_argument(7) else { return STATUS_INVALID_PARAMETER; };
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::file_io(args, length, offset_ptr) else { return STATUS_ACCESS_VIOLATION; };
    let offset = if request.offset_ptr == 0 { None } else {
        let Ok(raw) = uaccess::get_user_u64(request.offset_ptr) else { return STATUS_ACCESS_VIOLATION; };
        Some(raw as i64)
    };
    let report = crate::nt_io_report::IoReport { event: request.event, apc: call.args.a2,
        apc_context: call.args.a3, io_status: request.io_status, buffer: request.buffer };
    native_io_values(cur, request.file, report, request.length, offset, write)
}

/// `offset`: the offset argument (`None`: no pointer). # C: O(length)
fn native_io_values(cur: &sched::Task, handle: u32, report: crate::nt_io_report::IoReport,
                    length: u32, offset: Option<i64>, write: bool) -> u64 {
    let (event, io_status, buffer) = (report.event, report.io_status, report.buffer);
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let table = cur.thread_group.nt_handles();
    // A write handle without write-data access may append.
    let checked = if write {
        table.get_checked(native, None, FILE_WRITE_DATA).map(|object| (object, false))
            .or_else(|error| if u64::from(error.status()) == STATUS_ACCESS_DENIED {
                table.get_checked(native, None, FILE_APPEND_DATA).map(|object| (object, true)) } else { Err(error) })
    } else { table.get_checked(native, None, FILE_READ_DATA).map(|object| (object, false)) };
    let (object, append) = match checked { Ok(found) => found, Err(error) => return u64::from(error.status()) };
    let event_status = validate_io_event(cur, event);
    if event_status != STATUS_SUCCESS { return event_status; }
    if !write && !crate::nt_file_rw::writable(buffer, length) { return STATUS_ACCESS_VIOLATION; }
    if let Some(console) = object.condrv() {
        let reply = match crate::nt_condrv::file_io(cur, console, buffer, length, write) { Ok(reply) => reply, Err(status) => return status };
        let status = u64::from(reply.status);
        write_io_status(io_status, status, reply.information);
        signal_io_event(cur, event);
        return status;
    }
    if let Some(endpoint) = object.pipe_endpoint() {
        return crate::nt_pipe::io(cur, &object, &endpoint, report, length as usize, write);
    }
    if let Some(end) = object.mailslot_end() { return crate::nt_mailslot::io(cur, &object, &end, report, length as usize, write); }
    if let Some(socket) = object.socket() { return crate::nt_afd::file_io(cur, &object, socket, report, length, write); }
    // The null device completes overlapped I/O synchronously.  A synchronous
    // Win32 read/write wrapper does not provide the event/overlapped contract
    // this native device requires and reports `ERROR_INVALID_PARAMETER`; a
    // write consumes the bytes, while a read reaches EOF without a transfer.
    if object.native_device_name().is_some() {
        if report.event == 0 && report.apc == 0 { return STATUS_INVALID_PARAMETER; }
        if write {
            if length as usize > MAX_NT_IO { return STATUS_INVALID_PARAMETER; }
            let mut data = alloc::vec![0u8; length as usize];
            if length != 0 && uaccess::copy_from_user(&mut data, buffer).is_err() { return STATUS_ACCESS_VIOLATION; }
            write_io_status(report.io_status, STATUS_SUCCESS, u64::from(length));
            signal_io_event(cur, report.event);
            return STATUS_SUCCESS;
        }
        write_io_status(report.io_status, STATUS_END_OF_FILE, 0);
        signal_io_event(cur, report.event);
        return STATUS_END_OF_FILE;
    }
    let position = offset.filter(|at| *at != crate::nt_file_rw_policy::FILE_USE_FILE_POINTER_POSITION).map(|at| at as u64);
    if object.device_file().is_some() { return crate::nt_driver_io::io(cur, &object, report, length, position, write); }
    if length as usize > MAX_NT_IO { return STATUS_INVALID_PARAMETER; }
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    crate::nt_file_rw::transfer(cur, &object, &file, report, length, offset, write, append)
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

fn native_set_volume_information(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let Some(request) = crate::nt_file_sig::file_information(native_args(call)) else { return STATUS_INVALID_PARAMETER; };
    crate::nt_file_volume::set(cur, request.file, request.io_status, request.buffer,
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
    crate::nt_dir_enum::query(cur, request.directory, request.io_status, request.buffer,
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

fn flush(cur: &sched::Task, handle: u32, io_status: u64) -> u64 {
    if io_status == 0 { return STATUS_ACCESS_VIOLATION; }
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(handle);
    // Wine accepts either write or append access for NtFlushBuffersFile.
    let object = match table.get_checked(native, None, FILE_WRITE_DATA)
        .or_else(|_| table.get_checked(native, None, FILE_APPEND_DATA)) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    if let Some(console) = object.condrv() {
        let status = u64::from(crate::nt_condrv::flush(cur, console));
        write_io_status(io_status, status, 0);
        return status;
    }
    if let Some(endpoint) = object.pipe_endpoint() { return crate::nt_pipe::flush(cur, &object, &endpoint, io_status); }
    if object.device_file().is_some() { return crate::nt_driver_io::flush(cur, &object, io_status); }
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

fn cancel(cur: &sched::Task, handle: u32, ex: bool, io: Option<u64>, io_status: u64) -> u64 {
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let object = match table.get_checked(native, None, 0) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let pipe = object.pipe_endpoint();
    let device = object.device_file().is_some();
    let cancelled = pipe.as_ref().is_some_and(|endpoint| crate::nt_pipe::cancel(cur, endpoint, ex, io))
        || (device && crate::nt_driver_io::cancel(cur, &object, ex, io))
        || object.mailslot_end().is_some_and(|end| crate::nt_mailslot::cancel(cur, &end, ex, io))
        || object.socket().is_some_and(|socket| crate::nt_afd::cancel(cur, socket, ex, io));
    let directory_watch = crate::nt_directory_notify::cancel(cur, &object, ex, io);
    let registry_watch = object.kind() == sched::nt_object::NtObjectType::Key
        && crate::nt_registry::cancel(&object, cur.thread_group.leader_pid().tid, cur.tid, io);
    // Any object may be named; the process-wide form with nothing to cancel
    // reports so, whatever status block it named.
    let status = crate::nt_file_policy::cancel_status(ex, cancelled || directory_watch || registry_watch);
    if uaccess::put_user_u64(io_status, status).is_err() || put_io_status_information(io_status, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
    status
}

/// `NtCancelSynchronousIoFile`: cancel the operations the thread `handle`
/// names blocks on in this process (one status block or all); the status
/// is also written to `io_status`. # C: O(N_objects × N_ops)
fn cancel_synchronous(cur: &sched::Task, handle: u64, io: Option<u64>, io_status: u64) -> u64 {
    if io_status == 0 { return STATUS_ACCESS_VIOLATION; }
    let tid = if handle == u64::MAX - 1 { Ok(cur.tid) } else if handle > u32::MAX as u64 { Err(STATUS_INVALID_HANDLE) } else {
        cur.thread_group.nt_handles().get_checked(sched::nt_object::NtHandle::from_raw(handle as u32), Some(sched::nt_object::NtObjectType::Thread), THREAD_TERMINATE)
            .map_err(|error| u64::from(error.status()))
            .and_then(|object| object.task().map(|task| task.tid).ok_or(STATUS_INVALID_HANDLE))
    };
    let status = match tid {
        Err(status) => status,
        Ok(tid) => {
            let scope = sched::nt_object::IoCancel::Blocking { pid: cur.thread_group.leader_pid().tid, tid, io_status: io };
            if cur.thread_group.cancel_nt_io(scope) { STATUS_SUCCESS } else { STATUS_NOT_FOUND }
        }
    };
    if uaccess::put_user_u64(io_status, status).is_err() || put_io_status_information(io_status, 0).is_err() { return STATUS_ACCESS_VIOLATION; }
    status
}
/// `THREAD_TERMINATE`: the right a synchronous cancel needs on the thread.
const THREAD_TERMINATE: u32 = 0x0001;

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
        request.options, request.share_access, request.file_attributes, disposition, 0)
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
        request.share_access, 0, CreateDisposition::Open, 0)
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

/// Windows reports a missing path when an intermediate component has a
/// trailing space or dot, even though the VFS lookup exposes the failure as
/// an ordinary missing entry. # C: O(path length)
fn has_nonfinal_trimmed_component(path: &str) -> bool {
    let mut components = path.split('/').filter(|component| !component.is_empty()).peekable();
    while let Some(component) = components.next() {
        if components.peek().is_some() && (component.ends_with(' ') || component.ends_with('.')) { return true; }
    }
    false
}

/// The status for a failed lookup, distinguishing the missing name from the
/// missing path a search must keep walking past. # C: O(path length)
pub(crate) fn lookup_failure_status(path: &str, rv: i64) -> u64 {
    if rv.unsigned_abs() as i32 == Errno::Enoent.as_i32() {
        // A missing DOS drive link is a missing object, not a missing path
        // component.  The distinction is observable after DefineDosDevice
        // removes a temporary drive mapping.
        if path.strip_prefix("/windows/")
            .is_some_and(|rest| rest.len() == 1 && rest.as_bytes()[0].is_ascii_alphabetic()) {
            return crate::nt_file_status::STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if has_nonfinal_trimmed_component(path) { return crate::nt_file_status::STATUS_OBJECT_PATH_NOT_FOUND; }
        return crate::nt_file_status::missing_status(parent_resolves(path));
    }
    crate::nt_file_policy::status_from_errno(rv)
}

fn open_path(cur: &sched::Task, output: u64, desired: u32, attrs: u64, options: u32,
             sharing: u32, file_attributes: u32, disposition: CreateDisposition, io_status: u64) -> u64 {
    // An NT file open with no requested right is denied; the handle policy
    // still records SYNCHRONIZE for internally-created file objects, but that
    // is not an admission rule for a user open.
    if desired == 0 { return STATUS_ACCESS_DENIED; }
    // A name the kernel cannot decode is itself a failing open and must say so;
    // reporting only decodable ones leaves the worst case silent.
    let owner = cur.thread_group.leader_pid().tid as u64;
    if let Some(status) = crate::nt_pipe::open(cur, output, desired, attrs, options, disposition.rejects_existing()) {
        if status != STATUS_SUCCESS { report_open_failure(owner, "<named-pipe>", status); }
        return inherit_on_success(cur, status, output, attrs);
    }
    if let Some(status) = crate::nt_mailslot::open(cur, output, desired, attrs, options, sharing, disposition.rejects_existing()) { return inherit_on_success(cur, status, output, attrs); }
    if let Some(status) = crate::nt_condrv::open_at_root(cur, output, desired, attrs) { return inherit_on_success(cur, status, output, attrs); }
    // A by-id open's name is the binary id, not a path.
    let by_id = options & crate::nt_file_name_syntax::FILE_OPEN_BY_FILE_ID != 0;
    let syntax = match object_name(attrs).filter(|_| !by_id).map(|(root, raw)| (crate::nt_file_name_syntax::check(&raw, root != 0), raw)) {
        Some((Err(status), raw)) => { report_open_failure(owner, &raw, status); return status; }
        Some((Ok(syntax), _)) => syntax,
        None => Default::default(),
    };
    // An empty name rooted at a reparse-point directory is not an open of the
    // reparse target. Native NT rejects this form as invalid reparse data;
    // accepting it would attach delete-on-close to the target and later remove
    // the directory behind the link instead of the link itself.
    if let Some((root, raw)) = object_name(attrs) {
        if raw.is_empty() && root != 0 && options & crate::nt_reparse_path::FILE_OPEN_REPARSE_POINT == 0 {
            if let Some(object) = cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(root as u32), 0) {
                if object.file().is_some_and(|file| file.inode().reparse_tag() != 0) {
                    return STATUS_IO_REPARSE_DATA_INVALID;
                }
            }
        }
    }
    if let Some(status) = object_name(attrs).and_then(|(root, raw)| crate::nt_device_io::open_dos_device(cur, output,
        desired, sharing, options, disposition.rejects_existing(), attrs, root, &raw)) { return inherit_on_success(cur, status, output, attrs); }
    // Native object names do not have a VFS spelling. Resolve a device below
    // the NT object namespace before asking the VFS path owner to translate
    // the request; otherwise an absolute name such as
    // `\BaseNamedObjects\link\NUL` is reported as an undecodable path and
    // never reaches the device owner.
    if !by_id {
        if let Some((root, raw)) = object_name(attrs) {
            // DOS and UNC names are filesystem paths even though their NT
            // spelling begins with an object-manager prefix.  Do not send
            // them through the object namespace walk, which would reject
            // `\\??\\C:\\dir\\file` before the VFS resolver sees it.
            let volume_root = root != 0 && root <= u32::MAX as u64
                && cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(root as u32), 0)
                    .is_some_and(|object| matches!(object.fs_device(), Some(sched::nt_object::NtFsDevice::Volume(_))));
            let filesystem_root = root != 0 && root <= u32::MAX as u64
                && cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(root as u32), 0)
                    .is_some_and(|object| object.file().is_some());
            let volume_name = crate::nt_dos_drive::names_volume_device(&raw);
            if !volume_root && !filesystem_root && !volume_name && crate::nt_path::normalize_absolute_path(&raw).is_none() {
                let device = match crate::nt_device_io::device_named(attrs, &raw, &cur.thread_group.nt_handles()) {
                    Ok(device) => device,
                    Err(status) => return inherit_on_success(cur, status, output, attrs),
                };
                if let Some(device) = device {
                    let status = crate::nt_device_io::open(cur, output, desired, sharing, options, disposition.rejects_existing(), device);
                    if status != STATUS_SUCCESS { report_open_failure(owner, &raw, status); }
                    return inherit_on_success(cur, status, output, attrs);
                }
            }
        }
    }
    let path = if by_id {
        object_path_by_id(attrs, &cur.thread_group.nt_handles())
    } else {
        object_path_with_root(attrs, &cur.thread_group.nt_handles())
    };
    let Some(path) = path else {
        if !by_id && root_directory_is_not_directory(attrs, &cur.thread_group.nt_handles()) {
            let status = crate::nt_file_status::STATUS_OBJECT_PATH_NOT_FOUND;
            report_open_failure(owner, "<root-directory-file>", status);
            return status;
        }
        report_open_failure(owner, "<undecodable-object-name>", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    };
    let path = crate::nt_dir_enum::expand_aliases(cur, &path);
    if crate::nt_device_io::names_object(&path) {
        if let Some(status) = crate::nt_condrv::open_named(cur, output, desired, attrs) { return inherit_on_success(cur, status, output, attrs); }
    }
    let device = match crate::nt_device_io::device_named(attrs, &path, &cur.thread_group.nt_handles()) {
        Ok(device) => device,
        Err(status) => return inherit_on_success(cur, status, output, attrs),
    };
    let status = match device {
        Some(device) => crate::nt_device_io::open(cur, output, desired, sharing, options, disposition.rejects_existing(), device),
        None => open_path_resolved(cur, output, desired, &path, options, sharing, file_attributes, disposition, syntax, io_status, true, None),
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

/// File open of a device backed by Unix path `path` (`\Device\Null`): the
/// open is of that path, as an existing file. # C: O(path)
pub(crate) fn open_unix_device(cur: &sched::Task, output: u64, desired: u32, path: &str, options: u32, sharing: u32) -> u64 {
    open_path_resolved(cur, output, desired, path, options, sharing, 0, CreateDisposition::Open, Default::default(), 0, false, Some("\\Device\\Null"))
}

fn open_path_resolved(cur: &sched::Task, output: u64, desired: u32, path: &str, options: u32,
             sharing: u32, file_attributes: u32, disposition: CreateDisposition,
             syntax: crate::nt_file_name_syntax::NameSyntax, io_status: u64, claim_share: bool,
             native_device_name: Option<&'static str>) -> u64 {
    if sharing & !0x7 != 0 { return STATUS_INVALID_PARAMETER; }
    let path = match crate::nt_reparse_path::resolve(cur, path, options) {
        Ok(path) => path,
        Err(status) => return status,
    };
    let trailing_separator = syntax.trailing_separator || path.ends_with('/');
    let path = if trailing_separator && path != "/" {
        path.strip_suffix('/').unwrap_or(&path).into()
    } else { path };
    let delete = match crate::nt_file_policy::delete_on_close_admission(options, desired) {
        Some(delete) => delete,
        None => return STATUS_INVALID_PARAMETER,
    };
    let table = cur.thread_group.nt_handles();
    // The access mask decides what the descriptor must allow, never whether
    // the open is permitted: a mask with no data access at all opens
    // read-only. Refusing those failed every traverse of a directory and
    // every execute-only open of a module.
    let mut flags = match crate::nt_file_policy::open_mode(desired, options, false) {
        crate::nt_file_policy::NtOpenMode::ReadOnly => vfs::OpenFlags::O_RDONLY,
        crate::nt_file_policy::NtOpenMode::ReadWrite => vfs::OpenFlags::O_RDWR,
        crate::nt_file_policy::NtOpenMode::WriteOnly => vfs::OpenFlags::O_WRONLY,
        crate::nt_file_policy::NtOpenMode::Append => vfs::OpenFlags::O_WRONLY | vfs::OpenFlags::O_APPEND,
    };
    if options & FILE_DIRECTORY_FILE != 0 { flags |= vfs::OpenFlags::O_DIRECTORY; }
    if options & FILE_NON_DIRECTORY_FILE != 0 && path.ends_with('/') { return STATUS_INVALID_PARAMETER; }
    let mut lookup_flags = crate::nt_path::windows_lookup_flags();
    // The reparse router has already expanded intermediate name-surrogates
    // and deliberately left a final one intact for FILE_OPEN_REPARSE_POINT.
    // Keep that final component intact through the VFS walk as well; the
    // ordinary Windows open follows it, but an inspection/removal handle must
    // refer to the link object itself.
    lookup_flags.no_follow_final = options & crate::nt_reparse_path::FILE_OPEN_REPARSE_POINT != 0;
    let lookup = crate::pathresolve::resolve_at_path(crate::pathresolve::AT_FDCWD, &path, lookup_flags);
    let (resolved, created) = match lookup {
        Ok(_vp) if disposition.rejects_existing() => return STATUS_OBJECT_NAME_COLLISION,
        Ok(vp) => (vp, false),
        Err(rv) if disposition.allows_missing() && rv == -(Errno::Enoent.as_i32() as i64) => {
            // Validate the spelling before creating the missing final name.
            // A plain create of `name\\` is STATUS_OBJECT_NAME_INVALID; it
            // must not leave a regular file behind for the following
            // FILE_DIRECTORY_FILE create to collide with.
            if let Some(status) = crate::nt_file_status::trailing_separator_status(trailing_separator, options, false) {
                return status;
            }
            let mut parent_flags = crate::nt_path::windows_lookup_flags();
            parent_flags.parent = true;
            let parent = match crate::pathresolve::resolve_parent_at_flags(crate::pathresolve::AT_FDCWD, &path, parent_flags) {
                Ok(parent) => parent,
                Err(_) => return crate::nt_file_status::STATUS_OBJECT_PATH_NOT_FOUND,
            };
            let Some(name) = parent.last_component.clone() else { return STATUS_INVALID_PARAMETER; };
            let ctx = vfs::CreateCtx { idmap: &vfs::IDENTITY, cred: &crate::pathresolve::current_cred(), umask: cur.umask() as u16 };
            let mode = crate::nt_file_policy::creation_mode(file_attributes,
                options & FILE_DIRECTORY_FILE != 0, &name);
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
        Err(rv) => return lookup_failure_status(&path, rv),
    };
    // A name that turns out to be a directory is opened read-only even when
    // write access was asked for; the reference reaches the same result by
    // retrying the failed writable open.
    let is_directory = resolved.inode().file_type() == vfs::FileType::Directory;
    // The overwrite-style dispositions are invalid for an existing directory
    // opened with FILE_DIRECTORY_FILE; they are not writable directory opens.
    if !created && is_directory && options & FILE_DIRECTORY_FILE != 0 && disposition.truncates_existing() {
        return STATUS_INVALID_PARAMETER;
    }
    if let Some(status) = crate::nt_file_status::trailing_separator_status(trailing_separator, options, is_directory) { return status; }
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
    let share = if claim_share {
        let Some(share) = sched::nt_object::NtFileShare::claim(&file, desired, sharing) else {
            return STATUS_SHARING_VIOLATION;
        };
        Some(share)
    } else { None };
    // A mapped image cannot be opened to be deleted on close.
    if delete && sched::nt_object::NtFileShare::is_image_mapped(file.as_ref()) { return STATUS_CANNOT_DELETE; }
    if delete && crate::nt_file_policy::delete_on_close_read_only(disposition.allows_missing(), u32::from(file.inode().i_mode())) { return STATUS_CANNOT_DELETE; }
    // Overwrite-style dispositions cannot truncate an existing read-only file
    // unless the caller supplies FILE_ATTRIBUTE_READONLY, which is the NT
    // create contract used by the overwrite matrix.
    if !created && matches!(disposition, CreateDisposition::Overwrite | CreateDisposition::OverwriteIf)
        && u32::from(file.inode().i_mode()) & 0o222 == 0
        && file_attributes & 0x0000_0001 == 0 {
        return STATUS_ACCESS_DENIED;
    }
    if !created && disposition.truncates_existing() {
        if let Some(status) = crate::nt_file_mapped::open_truncate_status(sched::nt_object::NtFileShare::is_user_mapped(file.as_ref())) { return status; }
        if file.inode().truncate(0).is_err() { return STATUS_ACCESS_DENIED; }
    }
    let info = sched::nt_object::NtFileInfo::from_file(file.as_ref(), options);
    let object = table.new_file_with_optional_share_and_device(file, share, delete_state, info, native_device_name);
    let Some(handle) = table.insert(object, crate::nt_file_policy::granted_access(desired)) else {
        return STATUS_INVALID_PARAMETER;
    };
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() {
        let _ = table.close(handle);
        return STATUS_INVALID_PARAMETER;
    }
    if let Some(rollback) = rollback { rollback.set_armed(false); }
    if created {
        let readonly = u32::from(resolved.inode().i_mode()) & 0o222 == 0;
        let word = crate::nt_file_policy::created_attribute_word(file_attributes, is_directory, readonly);
        if let Some(word) = vfs::WindowsFileAttributes::from_raw(word, is_directory) { resolved.inode().set_windows_attributes(word); }
    }
    if io_status != 0 {
        let information = if created { FILE_CREATED } else {
            match disposition {
                CreateDisposition::Supersede => FILE_SUPERSEDED,
                CreateDisposition::Overwrite | CreateDisposition::OverwriteIf => FILE_OVERWRITTEN,
                CreateDisposition::Open | CreateDisposition::OpenIf | CreateDisposition::Create => FILE_OPENED,
            }
        };
        let _ = put_io_status_information(io_status, information);
    }
    STATUS_SUCCESS
}

fn io(cur: &sched::Task, addr: u64, write: bool) -> u64 {
    let request = match (read_u32(addr), read_u32_at(addr, 4), read_u64_at(addr, 8),
        read_u64_at(addr, 16), read_u32_at(addr, 24), read_u64_at(addr, 32)) {
        (Ok(handle), Ok(event), Ok(io_status), Ok(buffer), Ok(length), Ok(offset)) =>
            NtFileIoRequest { handle, event, io_status, buffer, length, offset },
        _ => return STATUS_INVALID_PARAMETER,
    };
    if request.io_status == 0 { return STATUS_ACCESS_VIOLATION; }
    let offset = if request.offset == 0 { None } else {
        let Ok(raw) = read_u64(request.offset) else { return STATUS_ACCESS_VIOLATION; };
        Some(raw as i64)
    };
    let report = crate::nt_io_report::IoReport { event: u64::from(request.event), apc: 0, apc_context: 0,
        io_status: request.io_status, buffer: request.buffer };
    native_io_values(cur, request.handle, report, request.length, offset, write)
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

fn reset_io_event(cur: &sched::Task, event: u64) {
    if event == 0 || event > u32::MAX as u64 { return; }
    let handle = sched::nt_object::NtHandle::from_raw(event as u32);
    if let Some(object) = cur.thread_group.nt_handles().get(handle, EVENT_MODIFY_STATE) {
        if let Some(event) = object.event() { event.reset(); }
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
    if class != crate::nt_file_name::UNIX_NAME_INFORMATION {
        if let Some(status) = crate::nt_file_default_info::class_status(class) { write_io_status(io_status, u64::from(status), 0); return u64::from(status); }
    }
    if let Some(status) = crate::nt_file_default_info::pseudo_handle_status(handle) { return u64::from(status); }
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let table = cur.thread_group.nt_handles();
    if class == crate::nt_file_name::UNIX_NAME_INFORMATION { return crate::nt_file_name_vfs::query_unix_name(&table, native, io_status, information, length); }
    let object = match table.get_checked(native, None, 0) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    if object.condrv().is_some() { return u64::from(crate::nt_condrv::file_information()); }
    if let Some(status) = crate::nt_pipe::default_information(&table, native, &object, class, information, length, io_status) { return status; }
    if let Some(end) = object.mailslot_end() {
        if class == FILE_NAME_INFORMATION {
            return crate::nt_mailslot::query_file_name_information(information, length, io_status);
        }
        return crate::nt_mailslot::query_information(&end, class, information, length, io_status);
    }
    if let Some(endpoint) = object.pipe_endpoint() {
        let read_attributes = table.get(native, crate::nt_pipe_info::FILE_READ_ATTRIBUTES).is_some();
        if let Some(status) = crate::nt_pipe::file_information(&endpoint, class, information, length, io_status, read_attributes) { return status; }
        return u64::from(crate::nt_file_default_info::STATUS_NOT_IMPLEMENTED);
    }
    if object.fs_device().is_some() { return u64::from(crate::nt_pipe_info::unanswered_status(class, length)); }
    if class == FILE_PIPE_INFORMATION || class == FILE_PIPE_LOCAL_INFORMATION {
        // Another object with no file behind it is the wrong type; a file
        // is not a pipe.
        return if object.file().is_some() { STATUS_INVALID_PARAMETER } else { crate::nt_file_status::STATUS_OBJECT_TYPE_MISMATCH };
    }
    if let Some(device) = object.device_file() {
        if class == FILE_MODE_INFORMATION {
            if length < core::mem::size_of::<u32>() as u32 {
                write_io_status(io_status, STATUS_INFO_LENGTH_MISMATCH, 0);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mode = crate::nt_file_policy::file_mode_from_options(device.options());
            if uaccess::put_user_u32(information, mode).is_err() {
                write_io_status(io_status, STATUS_ACCESS_VIOLATION, 0);
                return STATUS_ACCESS_VIOLATION;
            }
            write_io_status(io_status, STATUS_SUCCESS, core::mem::size_of::<u32>() as u64);
            return STATUS_SUCCESS;
        }
    }
    // An object with no file behind it answers no file class.
    let Some(file) = object.file() else { return crate::nt_file_status::STATUS_OBJECT_TYPE_MISMATCH; };
    let info = nt_stat(file.inode());
    if matches!(class, crate::nt_file_default_info::FILE_ACCESS_INFORMATION
        | crate::nt_file_default_info::FILE_IO_COMPLETION_NOTIFICATION_INFORMATION) {
        let access = table.access(native).unwrap_or(0);
        let record = match crate::nt_file_default_info::encode(
            class, length, access, 0, object.completion_modes(),
        ) {
            Ok(record) => record,
            Err(status) => {
                write_io_status(io_status, u64::from(status), 0);
                return u64::from(status);
            }
        };
        if uaccess::copy_to_user(information, &record).is_err() {
            write_io_status(io_status, STATUS_ACCESS_VIOLATION, 0);
            return STATUS_ACCESS_VIOLATION;
        }
        write_io_status(io_status, STATUS_SUCCESS, record.len() as u64);
        return STATUS_SUCCESS;
    }
    if class == FILE_ID_INFORMATION || class == FILE_STAT_INFORMATION {
        let (required, mut record) = if class == FILE_ID_INFORMATION {
            (24usize, alloc::vec![0u8; 24])
        } else {
            (72usize, alloc::vec![0u8; 72])
        };
        if (length as usize) < required {
            write_io_status(io_status, STATUS_INFO_LENGTH_MISMATCH, 0);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if class == FILE_ID_INFORMATION {
            let serial = crate::nt_file_name_vfs::file_drive_info(&file, u64::from(vfs::generic_fillattr(file.inode(), &vfs::IDENTITY).dev.raw()),
                |root, name, cap| crate::nt_device_io::read_root_file(cur, root, name, cap))
                .map_or(0, |drive| u64::from(drive.serial));
            record[0..8].copy_from_slice(&serial.to_ne_bytes());
            record[8..16].copy_from_slice(&info.index.to_ne_bytes());
        } else {
            let mut basic = [0u8; BASIC_SIZE];
            info.put_basic(&mut basic);
            record[0..8].copy_from_slice(&info.index.to_ne_bytes());
            record[8..40].copy_from_slice(&basic[0..32]);
            record[40..48].copy_from_slice(&info.allocation.to_ne_bytes());
            record[48..56].copy_from_slice(&info.end_of_file.to_ne_bytes());
            record[56..60].copy_from_slice(&basic[32..36]);
            record[64..68].copy_from_slice(&info.links.to_ne_bytes());
            record[68..72].copy_from_slice(&0x001f_01ffu32.to_ne_bytes());
        }
        if uaccess::copy_to_user(information, &record).is_err() {
            write_io_status(io_status, STATUS_ACCESS_VIOLATION, 0);
            return STATUS_ACCESS_VIOLATION;
        }
        write_io_status(io_status, STATUS_SUCCESS, required as u64);
        return STATUS_SUCCESS;
    }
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
        FILE_ID_INFORMATION => {
            out.resize(24, 0);
            let serial = crate::nt_file_name_vfs::file_drive_info(&file, u64::from(vfs::generic_fillattr(file.inode(), &vfs::IDENTITY).dev.raw()),
                |root, name, cap| crate::nt_device_io::read_root_file(cur, root, name, cap))
                .map_or(0, |drive| u64::from(drive.serial));
            out[0..8].copy_from_slice(&serial.to_ne_bytes());
            out[8..16].copy_from_slice(&info.index.to_ne_bytes());
            24
        }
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
        FILE_ATTRIBUTE_TAG_INFORMATION => {
            out.resize(8, 0);
            out[0..4].copy_from_slice(&info.attributes.to_ne_bytes());
            out[4..8].copy_from_slice(&file.inode().reparse_tag().to_ne_bytes());
            8
        }
        _ => {
            write_io_status(io_status, STATUS_INVALID_INFO_CLASS, 0);
            return STATUS_INVALID_INFO_CLASS;
        }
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
    if let Some(status) = crate::nt_file_default_info::pseudo_handle_status(handle) { return u64::from(status); }
    if let Some(status) = crate::nt_file_completion::set(&cur.thread_group.nt_handles(), handle, class, information, length, io_status) { return status; }
    if let Some(status) = crate::nt_file_disposition::set(cur, handle, class, information, length, io_status) { return status; }
    if class == FILE_IO_PRIORITY_HINT_INFORMATION {
        if length < 4 {
            write_io_status(io_status, crate::nt_dispatch::STATUS_INFO_LENGTH_MISMATCH, 0);
            return crate::nt_dispatch::STATUS_INFO_LENGTH_MISMATCH;
        }
        let Ok(hint) = read_u32(information) else { return STATUS_ACCESS_VIOLATION; };
        let status = crate::nt_file_policy::io_priority_hint_status(length, hint);
        write_io_status(io_status, status, 0);
        return status;
    }
    if length < 8 { return STATUS_INVALID_PARAMETER; }
    if class == sched::nt_object::mailslot_uapi::FILE_MAILSLOT_SET_INFORMATION { return crate::nt_mailslot::set_information(cur, handle, information, io_status); }
    let native = sched::nt_object::NtHandle::from_raw(handle);
    let table = cur.thread_group.nt_handles();
    let required = crate::nt_file_policy::set_information_access(class);
    let object = match table.get_checked(native, None, required) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    if class == FILE_PIPE_INFORMATION {
        if length < 8 { return STATUS_INVALID_PARAMETER; }
        let Some(endpoint) = object.pipe_endpoint() else { return crate::nt_file_status::STATUS_OBJECT_TYPE_MISMATCH; };
        let server = endpoint.side() == sched::nt_object::NtPipeSide::Server;
        if table.get(native, crate::nt_file_policy::pipe_information_access(server)).is_none() { return STATUS_ACCESS_DENIED; }
        let Ok(read_mode) = read_u32(information) else { return STATUS_INVALID_PARAMETER; };
        let Ok(completion_mode) = read_u32_at(information, 4) else { return STATUS_INVALID_PARAMETER; };
        let status = u64::from(endpoint.set_modes(read_mode, completion_mode));
        if status == STATUS_SUCCESS { write_io_status(io_status, STATUS_SUCCESS, 0); }
        return status;
    }
    let Some(file) = object.file() else { return STATUS_INVALID_HANDLE; };
    if class == FILE_VALID_DATA_LENGTH_INFORMATION {
        // This information class marks already-sized data as valid; it does
        // not extend EOF. Native admission requires FILE_WRITE_DATA and a
        // positive length covered by the file's current size.
        let Ok(value) = read_u64(information) else { return STATUS_INVALID_PARAMETER; };
        if value == 0 || value > i64::MAX as u64 || value > file.inode().size() {
            write_io_status(io_status, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        write_io_status(io_status, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    if class == FILE_BASIC_INFORMATION {
        if length < 40 { return STATUS_INVALID_PARAMETER; }
        let Ok(creation) = read_u64(information) else { return STATUS_INVALID_PARAMETER; };
        let Ok(atime) = read_u64_at(information, 8) else { return STATUS_INVALID_PARAMETER; };
        let Ok(mtime) = read_u64_at(information, 16) else { return STATUS_INVALID_PARAMETER; };
        let Ok(change) = read_u64_at(information, 24) else { return STATUS_INVALID_PARAMETER; };
        let Ok(attributes) = read_u32_at(information, 32) else { return STATUS_INVALID_PARAMETER; };
        let is_directory = file.inode().file_type() == vfs::FileType::Directory;
        let Some(windows_attributes) = vfs::WindowsFileAttributes::from_raw(crate::nt_file_policy::basic_attribute_word(attributes, is_directory), is_directory)
            .or_else(|| (attributes == 0).then(|| vfs::WindowsFileAttributes::initial(is_directory, false))) else {
            return STATUS_INVALID_PARAMETER;
        };
        if attributes != 0 {
            file.inode().set_windows_attributes(windows_attributes);
            // The read-only attribute is the file's write permission.
            let stat = file.inode().getattr(&vfs::idmap::Idmap::identity());
            let mode = crate::nt_file_policy::basic_attribute_mode(stat.mode as u32, attributes, is_directory, cur.umask() as u32);
            let rv = crate::perms_common::do_chmod(&vfs::VfsPath::from_file(&file), mode as u16);
            if rv < 0 { return crate::nt_file_policy::status_from_errno(rv); }
        }
        let mut ia = vfs::Iattr { ctime: vfs::Timespec64::ZERO, ..Default::default() };
        let (atime, mtime) = crate::nt_file_policy::basic_set_times(creation as i64, atime as i64, mtime as i64, change as i64);
        if let Some(value) = atime {
            ia.valid |= vfs::ATTR_ATIME | vfs::ATTR_ATIME_SET; ia.atime = value;
        }
        if let Some(value) = mtime {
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
    let Ok(value) = read_u64(information) else { return STATUS_INVALID_PARAMETER; };
    let result = match class {
        FILE_POSITION_INFORMATION => { file.set_pos(value); Ok(()) }
        FILE_END_OF_FILE_INFORMATION => {
            let mapped = sched::nt_object::NtFileShare::is_user_mapped(file.as_ref());
            if let Some(status) = crate::nt_file_mapped::set_eof_status(mapped, file.inode().size(), value) {
                write_io_status(io_status, status, 0);
                return status;
            }
            file.inode().truncate(value).map_err(|_| ())
        }
        _ => {
            write_io_status(io_status, STATUS_INVALID_INFO_CLASS, 0);
            return STATUS_INVALID_INFO_CLASS;
        }
    };
    match result {
        Ok(()) => { write_io_status(io_status, STATUS_SUCCESS, 0); STATUS_SUCCESS }
        Err(()) => { write_io_status(io_status, STATUS_ACCESS_DENIED, 0); STATUS_ACCESS_DENIED }
    }
}

fn query_directory(cur: &sched::Task, addr: u64) -> u64 {
    let (handle, io_status, information, length, class) = match (
        read_u32(addr), read_u64_at(addr, 8), read_u64_at(addr, 16),
        read_u32_at(addr, 24), read_u32_at(addr, 28)) {
        (Ok(handle), Ok(io_status), Ok(information), Ok(length), Ok(class)) =>
            (handle, io_status, information, length, class),
        _ => return STATUS_INVALID_PARAMETER,
    };
    crate::nt_dir_enum::query(cur, handle, io_status, information, length, class, (None, false, false))
}

fn put_i64(out: &mut [u8], offset: usize, value: i64) {
    out[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
}

/// The one stat source for every NT information record of `inode`. # C: O(1)
pub(crate) fn nt_stat(inode: &vfs::Inode) -> crate::nt_file_info::NtFileStat {
    let mut attributes = inode.windows_attributes().raw();
    if inode.reparse_tag() != 0 { attributes |= crate::nt_dir_enum::FILE_ATTRIBUTE_REPARSE_POINT; }
    crate::nt_file_info::NtFileStat::new(&vfs::generic_fillattr(inode, &vfs::IDENTITY), attributes)
}

fn object_path(attrs: u64) -> Option<String> {
    use crate::nt_object_name as record;
    if !record::attributes_declare_a_name(read_u32_at(attrs, record::ATTRIBUTES_LENGTH).ok()?)
        || read_u64_at(attrs, record::ATTRIBUTES_ROOT_DIRECTORY).ok()? != 0 { return None; }
    let (_, path) = object_name(attrs)?;
    crate::nt_path::normalize_absolute_path(&path)
}

pub(crate) fn object_path_with_root(attrs: u64, table: &sched::nt_object::NtHandleTable) -> Option<String> {
    if !crate::nt_object_name::attributes_declare_a_name(read_u32_at(attrs, crate::nt_object_name::ATTRIBUTES_LENGTH).ok()?) { return None; }
    let root = read_u64_at(attrs, crate::nt_object_name::ATTRIBUTES_ROOT_DIRECTORY).ok()?;
    let (_, raw) = object_name(attrs)?;
    let raw_is_empty = raw.is_empty();
    let path = crate::nt_path::normalize_path(&crate::nt_file_name_vfs::drive_spelling(raw))?;
    if path.starts_with('/') { return Some(path); }
    if root == 0 { return None; }
    if root > u32::MAX as u64 { return None; }
    let object = table.get(sched::nt_object::NtHandle::from_raw(root as u32), 0)?;
    if !path.starts_with('/') {
        if let Some(sched::nt_object::NtFsDevice::Volume(index)) = object.fs_device() {
            let mut volume_root = String::from("/windows/");
            volume_root.push((b'a' + index) as char);
            if !path.is_empty() {
                volume_root.push('/');
                volume_root.push_str(&path);
            }
            return Some(volume_root);
        }
    }
    let file = object.file()?;
    let base = String::from_utf8(file.dentry().absolute_path()).ok()?;
    if file.inode().file_type() != vfs::FileType::Directory && !raw_is_empty { return None; }
    crate::nt_path::resolve_object_path(Some(&base), &path)
}

fn object_path_by_id(attrs: u64, table: &sched::nt_object::NtHandleTable) -> Option<String> {
    use crate::nt_object_name as record;
    if !record::attributes_declare_a_name(read_u32_at(attrs, record::ATTRIBUTES_LENGTH).ok()?) { return None; }
    let root = read_u64_at(attrs, record::ATTRIBUTES_ROOT_DIRECTORY).ok()?;
    if root == 0 || root > u32::MAX as u64 { return None; }
    let name = read_u64_at(attrs, record::ATTRIBUTES_OBJECT_NAME).ok()?;
    if name == 0 { return None; }
    let len = read_u16_at(name, record::NAME_LENGTH).ok()?;
    if len < 8 || len & 1 != 0 { return None; }
    let buffer = read_u64_at(name, record::NAME_BUFFER).ok()?;
    let mut bytes = [0u8; 8];
    uaccess::copy_from_user(&mut bytes, buffer).ok()?;
    let wanted = u64::from_ne_bytes(bytes);
    if wanted == 0 { return None; }
    let object = table.get(sched::nt_object::NtHandle::from_raw(root as u32), 0)?;
    let file = object.file()?;
    if file.inode().file_type() != vfs::FileType::Directory { return None; }
    let inode = file.inode().i_sb()?.ilookup_hold(wanted)?;
    let dentry = vfs::d_find_hashed_alias(inode.as_ref())?;
    String::from_utf8(dentry.absolute_path()).ok()
}

fn root_directory_is_not_directory(attrs: u64, table: &sched::nt_object::NtHandleTable) -> bool {
    let root = read_u64_at(attrs, crate::nt_object_name::ATTRIBUTES_ROOT_DIRECTORY).ok().unwrap_or(0);
    if root == 0 || root > u32::MAX as u64 { return false; }
    let Some(object) = table.get(sched::nt_object::NtHandle::from_raw(root as u32), 0) else { return false; };
    object.file().is_some_and(|file| file.inode().file_type() != vfs::FileType::Directory)
}

pub(crate) fn object_name(attrs: u64) -> Option<(u64, String)> {
    use crate::nt_object_name as record;
    let name = read_u64_at(attrs, record::ATTRIBUTES_OBJECT_NAME).ok()?;
    if name == 0 { return None; }
    // The count is 16 bits wide and the buffer capacity sits beside it, so a
    // wider read reports a length no name can have and refuses every name a
    // native caller produces.
    let root = read_u64_at(attrs, record::ATTRIBUTES_ROOT_DIRECTORY).ok()?;
    let raw_len = read_u16_at(name, record::NAME_LENGTH).ok()?;
    // A zero-length name is valid when RootDirectory identifies the object
    // itself; an unrooted empty name still does not identify an NT object.
    let len = if raw_len == 0 {
        (root != 0).then_some(0)?
    } else {
        record::name_bytes(raw_len)?
    };
    let mut bytes = vec![0u8; len];
    if len != 0 {
        let buffer = read_u64_at(name, record::NAME_BUFFER).ok()?;
        uaccess::copy_from_user(&mut bytes, buffer).ok()?;
    }
    let path = utf16_string(&bytes)?;
    Some((root, path))
}

fn utf16_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() & 1 != 0 { return None; }
    let units = bytes.chunks_exact(2)
        .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
        .collect::<alloc::vec::Vec<_>>();
    crate::nt_path::decode_utf16(&units)
}
