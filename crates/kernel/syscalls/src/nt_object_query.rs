//! Native object metadata query for the Windows personality.

#![cfg(target_os = "oxide-kernel")]

use alloc::string::String;
use syscall::nt::{NtCall, NtService};
use crate::nt_handle_flag_info as hfi;

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
const OBJECT_BASIC_INFORMATION: u32 = 0;
const OBJECT_BASIC_INFORMATION_BYTES: usize = 56;
const OBJECT_NAME_INFORMATION: u32 = 1;
const OBJECT_TYPE_INFORMATION: u32 = 2;
const OBJECT_TYPES_INFORMATION: u32 = 3;
const OBJECT_NAME_HEADER_BYTES: usize = 16;
/// Access bits a handle table keeps for its own inherit and protect flags.
const RESERVED_HANDLE_BITS: u32 = 0x0c00_0000;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;

/// Return the handle's granted access in the x64 object-basic layout.
/// # C: O(1) plus usercopy
pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service != NtService::QueryObject { return None; }
    let Some(cur) = sched::live::current() else { return Some(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return Some(STATUS_INVALID_PARAMETER); }
    let return_length = call.args.a4;
    if return_length != 0 && uaccess::put_user_u32(return_length, 0).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    let table = cur.thread_group.nt_handles();
    let class = crate::nt_obj_sig::ulong(call.args.a1);
    if class == hfi::OBJECT_HANDLE_FLAG_INFORMATION {
        if let Err(status) = hfi::admit(class, crate::nt_obj_sig::ulong(call.args.a3)) { return Some(status); }
        let raw = hfi::server_handle(call.args.a0);
        let flags = if hfi::is_magic(raw, sched::nt_object::thread_token(&cur).is_some()) { 0 } else {
            let Some(flags) = table.flags(sched::nt_object::NtHandle::from_raw(raw)) else { return Some(STATUS_INVALID_HANDLE); };
            flags
        };
        if uaccess::copy_to_user(call.args.a2, &hfi::record_from_flags(flags)).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
        if return_length != 0 && uaccess::put_user_u32(return_length, hfi::RECORD_BYTES as u32).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
        return Some(STATUS_SUCCESS);
    }
    // The information class and the buffer length are `ULONG`s; the length
    // arrives in a register and the return-length pointer in a frame word.
    let length = crate::nt_obj_sig::ulong(call.args.a3) as usize;
    // The types list names no object; the handle is not consulted.
    if class == OBJECT_TYPES_INFORMATION {
        let Some((bytes, total)) = crate::nt_object_type_info::encode_all(call.args.a2, length) else { return Some(STATUS_INVALID_PARAMETER); };
        if !bytes.is_empty() && uaccess::copy_to_user(call.args.a2, &bytes[..bytes.len().min(length)]).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
        if return_length != 0 && uaccess::put_user_u32(return_length, total as u32).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
        return Some(if total > length { STATUS_INFO_LENGTH_MISMATCH } else { STATUS_SUCCESS });
    }
    // The basic record's size is judged before the handle.
    if class == OBJECT_BASIC_INFORMATION && length < OBJECT_BASIC_INFORMATION_BYTES { return Some(STATUS_INFO_LENGTH_MISMATCH); }
    // A pseudo-handle names the caller's own process, thread or token, with
    // every right; any other value is a table entry.
    let raw = hfi::server_handle(call.args.a0);
    let object = match crate::nt_handle_obj::object(&cur, raw, None, 0) { Ok(object) => object, Err(status) => return Some(status) };
    let pseudo = crate::nt_duplicate_policy::source(raw) != crate::nt_duplicate_policy::Source::Table;
    match class {
        OBJECT_BASIC_INFORMATION => {
            let access = if pseudo { !RESERVED_HANDLE_BITS } else {
                let Some(access) = table.access(sched::nt_object::NtHandle::from_raw(raw)) else { return Some(STATUS_INVALID_HANDLE); };
                access
            };
            // Every handle in every process to the object, and every
            // reference to it, this query's own included.
            let handle_count = object.handle_count();
            let pointer_count = alloc::sync::Arc::strong_count(&object) as u32;
            if call.args.a2 == 0 { return Some(STATUS_ACCESS_VIOLATION); }
            let mut output = [0u8; OBJECT_BASIC_INFORMATION_BYTES];
            output[4..8].copy_from_slice(&access.to_le_bytes());
            output[8..12].copy_from_slice(&handle_count.to_le_bytes());
            output[12..16].copy_from_slice(&pointer_count.to_le_bytes());
            if uaccess::copy_to_user(call.args.a2, &output).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
            if return_length != 0 && uaccess::put_user_u32(return_length, OBJECT_BASIC_INFORMATION_BYTES as u32).is_err() { return Some(STATUS_ACCESS_VIOLATION); }
            Some(STATUS_SUCCESS)
        }
        OBJECT_NAME_INFORMATION => query_name(&object, call.args.a2, length, return_length),
        OBJECT_TYPE_INFORMATION => query_type(object.kind(), call.args.a2, length, return_length),
        _ => Some(STATUS_INVALID_INFO_CLASS),
    }
}

/// `NtSetInformationObject`: only `ObjectHandleFlagInformation` exists;
/// the handle table owns both flags. # C: O(1) plus usercopy
pub fn set_information(args: syscall::SyscallArgs) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    if let Err(status) = hfi::admit(crate::nt_obj_sig::ulong(args.a1), crate::nt_obj_sig::ulong(args.a3)) { return status; }
    let mut record = [0u8; hfi::RECORD_BYTES];
    if uaccess::copy_from_user(&mut record, args.a2).is_err() { return STATUS_ACCESS_VIOLATION; }
    let raw = hfi::server_handle(args.a0);
    if hfi::is_magic(raw, sched::nt_object::thread_token(&cur).is_some()) { return hfi::STATUS_ACCESS_DENIED; }
    let table = cur.thread_group.nt_handles();
    match table.set_flags(sched::nt_object::NtHandle::from_raw(raw), hfi::flags_from_record(record)) {
        Some(()) => STATUS_SUCCESS,
        None => STATUS_INVALID_HANDLE,
    }
}

fn query_name(object: &sched::nt_object::NtObject, output: u64, length: usize, return_length: u64) -> Option<u64> {
    let file = (object.kind() == sched::nt_object::NtObjectType::File).then(|| object.file()).flatten();
    if let Some(name) = object.native_device_name() {
        return query_file_name(name, output, length, return_length, true);
    }
    if let Some(name) = file.as_ref().and_then(|file| crate::nt_file_name_vfs::object_name(file)) {
        return query_file_name(&name, output, length, return_length, true);
    }
    // Pipe and mailslot ends and the devices opened themselves are named
    // as their objects, with the file overflow ladder; an unpublished pipe
    // has no path.
    match crate::nt_pipe::file_object_name(object) {
        Some(Ok(name)) => return query_file_name(&name, output, length, return_length, true),
        Some(Err(status)) => return Some(u64::from(status)),
        None => {}
    }
    // A file opened on a device is named by its device, with the overflow
    // ladder a file name answers with.
    if let Some(name) = object.device_file().and_then(|open| sched::nt_object::object_name(open.device())) {
        return query_file_name(&name, output, length, return_length, true);
    }
    if let Some(key) = object.registry_key() {
        return match crate::nt_registry::object_name(&key) {
            Ok(name) => query_file_name(&name, output, length, return_length, false),
            Err(status) => Some(status),
        };
    }
    let name = query_object_name(object);
    if name.is_empty() {
        if return_length != 0 && uaccess::put_user_u32(return_length, OBJECT_NAME_HEADER_BYTES as u32).is_err() { return Some(STATUS_INVALID_PARAMETER); }
        if length < OBJECT_NAME_HEADER_BYTES { return Some(STATUS_INFO_LENGTH_MISMATCH); }
        if output == 0 { return Some(STATUS_INVALID_PARAMETER); }
        if uaccess::copy_to_user(output, &[0u8; OBJECT_NAME_HEADER_BYTES]).is_err() { return Some(STATUS_INVALID_PARAMETER); }
        return Some(STATUS_SUCCESS);
    }
    let units: alloc::vec::Vec<u16> = name.encode_utf16().collect();
    let bytes = units.len().checked_mul(2)?.checked_add(2)?;
    let required = OBJECT_NAME_HEADER_BYTES.checked_add(bytes)?;
    if return_length != 0 && uaccess::put_user_u32(return_length, required as u32).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    if length < required { return Some(STATUS_INFO_LENGTH_MISMATCH); }
    if output == 0 { return Some(STATUS_INVALID_PARAMETER); }
    let mut buffer = alloc::vec![0u8; required];
    buffer[0..2].copy_from_slice(&(bytes as u16 - 2).to_ne_bytes());
    buffer[2..4].copy_from_slice(&(bytes as u16).to_ne_bytes());
    buffer[8..16].copy_from_slice(&(output + OBJECT_NAME_HEADER_BYTES as u64).to_ne_bytes());
    for (index, unit) in units.iter().enumerate() { buffer[OBJECT_NAME_HEADER_BYTES + index * 2..OBJECT_NAME_HEADER_BYTES + index * 2 + 2].copy_from_slice(&unit.to_ne_bytes()); }
    if uaccess::copy_to_user(output, &buffer).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    Some(STATUS_SUCCESS)
}

/// Window-station objects are globally named, while a desktop handle's
/// `ObjectNameInformation` is the desktop-relative `\Name` in the native
/// contract.  The namespace still owns the canonical full path for lookup;
/// only this metadata presentation is relative for desktops.
fn query_object_name(object: &sched::nt_object::NtObject) -> String {
    let Some(path) = sched::nt_object::object_name(object) else { return String::new(); };
    if object.kind() != sched::nt_object::NtObjectType::Desktop { return path; }
    let Some(leaf) = path.rsplit('\\').next().filter(|leaf| !leaf.is_empty()) else { return String::new(); };
    let mut name = String::new();
    name.push('\\');
    name.push_str(leaf);
    name
}

/// File-object name reply: a buffer holding the header but not the whole
/// name answers `STATUS_BUFFER_OVERFLOW` with the required size, so a caller
/// can grow its buffer once. # C: O(name)
fn query_file_name(name: &str, output: u64, length: usize, return_length: u64, file_style: bool) -> Option<u64> {
    let units: alloc::vec::Vec<u16> = name.encode_utf16().collect();
    let bytes = units.len().checked_mul(2)?;
    let required = OBJECT_NAME_HEADER_BYTES.checked_add(bytes)?.checked_add(2)?;
    if return_length != 0 && uaccess::put_user_u32(return_length, required as u32).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    match crate::nt_file_name::fit_name(length, OBJECT_NAME_HEADER_BYTES, OBJECT_NAME_HEADER_BYTES, bytes + 2) {
        crate::nt_file_name::NameFit::LengthMismatch => return Some(STATUS_INFO_LENGTH_MISMATCH),
        crate::nt_file_name::NameFit::Overflow { .. } => return Some(if file_style { STATUS_BUFFER_OVERFLOW } else { STATUS_INFO_LENGTH_MISMATCH }),
        crate::nt_file_name::NameFit::Complete => {}
    }
    if output == 0 { return Some(STATUS_INVALID_PARAMETER); }
    let mut buffer = alloc::vec![0u8; required];
    buffer[0..2].copy_from_slice(&(bytes as u16).to_ne_bytes());
    buffer[2..4].copy_from_slice(&(bytes as u16 + 2).to_ne_bytes());
    buffer[8..16].copy_from_slice(&(output + OBJECT_NAME_HEADER_BYTES as u64).to_ne_bytes());
    for (index, unit) in units.iter().enumerate() { buffer[OBJECT_NAME_HEADER_BYTES + index * 2..OBJECT_NAME_HEADER_BYTES + index * 2 + 2].copy_from_slice(&unit.to_ne_bytes()); }
    if uaccess::copy_to_user(output, &buffer).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    Some(STATUS_SUCCESS)
}

fn query_type(kind: sched::nt_object::NtObjectType, output: u64, length: usize, return_length: u64) -> Option<u64> {
    let record = crate::nt_object_type_info::encode(&crate::nt_object_type_info::for_handle(kind), output)?;
    if return_length != 0 && uaccess::put_user_u32(return_length, record.len() as u32).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    if length < record.len() { return Some(STATUS_INFO_LENGTH_MISMATCH); }
    if output == 0 { return Some(STATUS_INVALID_PARAMETER); }
    if uaccess::copy_to_user(output, &record).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    Some(STATUS_SUCCESS)
}
