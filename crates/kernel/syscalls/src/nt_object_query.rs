//! Native object metadata query for the Windows personality.

#![cfg(target_os = "oxide-kernel")]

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
const OBJECT_NAME_HEADER_BYTES: usize = 16;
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
    // The caller's own process and thread have a type without a table
    // entry; a driver host maps its own thread from this query (`31gi§6`).
    if let Some(pseudo) = crate::nt_obj_sig::pseudo_handle(call.args.a0) {
        if crate::nt_obj_sig::ulong(call.args.a1) != OBJECT_TYPE_INFORMATION { return Some(STATUS_INVALID_HANDLE); }
        let kind = match pseudo {
            crate::nt_obj_sig::PseudoHandle::CurrentProcess => sched::nt_object::NtObjectType::Process,
            crate::nt_obj_sig::PseudoHandle::CurrentThread => sched::nt_object::NtObjectType::Thread,
        };
        return query_type(kind, call.args.a2, crate::nt_obj_sig::ulong(call.args.a3) as usize, return_length);
    }
    let handle = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
    let Some(object) = table.get(handle, 0) else { return Some(STATUS_INVALID_HANDLE); };
    // The information class and the buffer length are `ULONG`s; the length
    // arrives in a register and the return-length pointer in a frame word.
    let length = crate::nt_obj_sig::ulong(call.args.a3) as usize;
    match crate::nt_obj_sig::ulong(call.args.a1) {
        OBJECT_BASIC_INFORMATION => {
            let Some((access, handle_count)) = table.access_and_handle_count(handle) else { return Some(STATUS_INVALID_HANDLE); };
            if return_length != 0 && uaccess::put_user_u32(return_length, OBJECT_BASIC_INFORMATION_BYTES as u32).is_err() { return Some(STATUS_INVALID_PARAMETER); }
            if length < OBJECT_BASIC_INFORMATION_BYTES { return Some(STATUS_INFO_LENGTH_MISMATCH); }
            if call.args.a2 == 0 { return Some(STATUS_INVALID_PARAMETER); }
            let mut output = [0u8; OBJECT_BASIC_INFORMATION_BYTES];
            output[4..8].copy_from_slice(&access.to_le_bytes());
            output[8..12].copy_from_slice(&handle_count.to_le_bytes());
            if uaccess::copy_to_user(call.args.a2, &output).is_err() { return Some(STATUS_INVALID_PARAMETER); }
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
    if let Some(name) = file.as_ref().and_then(|file| crate::nt_file_name_vfs::object_name(file)) {
        return query_file_name(&name, output, length, return_length);
    }
    let name = sched::nt_object::object_name(object).unwrap_or_default();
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

/// File-object name reply: a buffer holding the header but not the whole
/// name answers `STATUS_BUFFER_OVERFLOW` with the required size, so a caller
/// can grow its buffer once. # C: O(name)
fn query_file_name(name: &str, output: u64, length: usize, return_length: u64) -> Option<u64> {
    let units: alloc::vec::Vec<u16> = name.encode_utf16().collect();
    let bytes = units.len().checked_mul(2)?;
    let required = OBJECT_NAME_HEADER_BYTES.checked_add(bytes)?.checked_add(2)?;
    if return_length != 0 && uaccess::put_user_u32(return_length, required as u32).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    match crate::nt_file_name::fit_name(length, OBJECT_NAME_HEADER_BYTES, OBJECT_NAME_HEADER_BYTES, bytes + 2) {
        crate::nt_file_name::NameFit::LengthMismatch => return Some(STATUS_INFO_LENGTH_MISMATCH),
        crate::nt_file_name::NameFit::Overflow { .. } => return Some(STATUS_BUFFER_OVERFLOW),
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
    let name = match kind {
        sched::nt_object::NtObjectType::Process => "Process", sched::nt_object::NtObjectType::Thread => "Thread",
        sched::nt_object::NtObjectType::File => "File", sched::nt_object::NtObjectType::Directory => "Directory",
        sched::nt_object::NtObjectType::Section => "Section", sched::nt_object::NtObjectType::SymbolicLink => "SymbolicLink",
        sched::nt_object::NtObjectType::Event => "Event", sched::nt_object::NtObjectType::Semaphore => "Semaphore",
        sched::nt_object::NtObjectType::Mutant => "Mutant", sched::nt_object::NtObjectType::Timer => "Timer",
        sched::nt_object::NtObjectType::CompletionPort => "IoCompletion", sched::nt_object::NtObjectType::Token => "Token",
        sched::nt_object::NtObjectType::Key => "Key", sched::nt_object::NtObjectType::Job => "Job",
        sched::nt_object::NtObjectType::NamedPipe => "NamedPipe", sched::nt_object::NtObjectType::ActivationContext => "ActivationContext",
        sched::nt_object::NtObjectType::WindowStation => "WindowStation", sched::nt_object::NtObjectType::Desktop => "Desktop", sched::nt_object::NtObjectType::KeyedEvent => "KeyedEvent",
        // A device handle comes only from a file open of the device's name.
        sched::nt_object::NtObjectType::Device => "File",
        // Driver-host managers and IRP handles have no named type (`31gi§2`).
        sched::nt_object::NtObjectType::DeviceManager | sched::nt_object::NtObjectType::IoRequest => "",
    };
    let record = crate::nt_object_type_info::encode(name, output)?;
    if return_length != 0 && uaccess::put_user_u32(return_length, record.len() as u32).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    if length < record.len() { return Some(STATUS_INFO_LENGTH_MISMATCH); }
    if output == 0 { return Some(STATUS_INVALID_PARAMETER); }
    if uaccess::copy_to_user(output, &record).is_err() { return Some(STATUS_INVALID_PARAMETER); }
    Some(STATUS_SUCCESS)
}
