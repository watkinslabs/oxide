//! `NtSetInformationFile` completion classes: bind a file or pipe end to a
//! completion port (`CreateIoCompletionPort`), add notification modes
//! (`SetFileCompletionNotificationModes`). The status ladder is
//! `nt_file_completion_policy`; the binding is the file object's own.

#![cfg(target_os = "oxide-kernel")]

use crate::nt_access::IO_COMPLETION_MODIFY_STATE;
use crate::nt_file_completion_policy::{self as policy, Port, Target};
use sched::nt_object::{NtHandle, NtHandleTable, NtObject};

/// Apply one completion class; the status is also the status block's.
/// `None` for every other class. # C: O(1)
pub(crate) fn set(table: &NtHandleTable, handle: u32, class: u32, information: u64, length: u32, io_status: u64) -> Option<u64> {
    if !policy::is_completion_class(class) { return None; }
    let status = apply(table, handle, class, information, length);
    crate::nt_file::write_io_status(io_status, status, 0);
    Some(status)
}

fn apply(table: &NtHandleTable, handle: u32, class: u32, information: u64, length: u32) -> u64 {
    if let Some(status) = policy::length_status(class, length) { return status; }
    let object = table.get(NtHandle::from_raw(handle), 0);
    let target = target(object.as_deref());
    if class == policy::FILE_IO_COMPLETION_NOTIFICATION_INFORMATION {
        let status = policy::modes_status(target);
        if status != 0 { return status; }
        let Ok(modes) = uaccess::get_user_u32(information) else { return crate::nt_file_status::STATUS_ACCESS_VIOLATION; };
        return match object.map(|object| object.add_completion_modes(modes)) { Some(Ok(())) => 0, _ => crate::nt_file_status::STATUS_INVALID_PARAMETER };
    }
    let (Ok(port_handle), Ok(key)) = (uaccess::get_user_u64(information), uaccess::get_user_u64(information + policy::COMPLETION_KEY_OFFSET)) else {
        return crate::nt_file_status::STATUS_ACCESS_VIOLATION;
    };
    let port_native = NtHandle::from_raw(port_handle as u32);
    let port_object = table.get(port_native, 0);
    let port = match (port_object.as_ref().and_then(|object| object.completion()), table.get(port_native, IO_COMPLETION_MODIFY_STATE)) {
        _ if port_handle > u64::from(u32::MAX) || port_object.is_none() => Port::Missing,
        (None, _) => Port::NotPort,
        (Some(_), None) => Port::NoModifyState,
        (Some(_), Some(_)) => Port::Found,
    };
    let status = policy::bind_status(target, port);
    if status != 0 { return status; }
    let (Some(object), Some(port)) = (object, port_object.and_then(|object| object.completion())) else { return crate::nt_file_status::STATUS_INVALID_HANDLE; };
    // A concurrent binding between the judgement and here loses as a second binding.
    match object.bind_file_completion(port, key) { Ok(()) => 0, Err(_) => crate::nt_file_status::STATUS_INVALID_PARAMETER }
}

fn target(object: Option<&NtObject>) -> Target {
    let Some(object) = object else { return Target::Missing; };
    match object.overlapped() {
        None => Target::NotFile,
        Some(overlapped) => Target::File { overlapped, bound: object.file_completion().is_some() },
    }
}
