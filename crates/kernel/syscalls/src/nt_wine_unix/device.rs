//! Driver-host server requests (`31gi§3`): decode the request record, call
//! the one owner (`sched::nt_object::driver`), encode the reply.

#[cfg(target_os = "oxide-kernel")]
use super::*;
use sched::nt_object::driver::uapi::{STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_PATH_SYNTAX_BAD};

pub(super) const SERVER_REQ_SET_IRP_RESULT: u32 = 139;
pub(super) const SERVER_REQ_CREATE_DEVICE_MANAGER: u32 = 251;
pub(super) const SERVER_REQ_CREATE_DEVICE: u32 = 252;
pub(super) const SERVER_REQ_DELETE_DEVICE: u32 = 253;
pub(super) const SERVER_REQ_GET_NEXT_DEVICE_REQUEST: u32 = 254;
pub(super) const SERVER_REQ_GET_KERNEL_OBJECT_PTR: u32 = 255;
pub(super) const SERVER_REQ_SET_KERNEL_OBJECT_PTR: u32 = 256;
pub(super) const SERVER_REQ_GRAB_KERNEL_OBJECT: u32 = 257;
pub(super) const SERVER_REQ_RELEASE_KERNEL_OBJECT: u32 = 258;
pub(super) const SERVER_REQ_GET_KERNEL_OBJECT_HANDLE: u32 = 259;

/// Whether `request` is one of the driver-host requests. # C: O(1)
pub(super) const fn is_device_request(request: u32) -> bool {
    request == SERVER_REQ_SET_IRP_RESULT || (request >= SERVER_REQ_CREATE_DEVICE_MANAGER && request <= SERVER_REQ_GET_KERNEL_OBJECT_HANDLE)
}

/// Request fields after the header (`31gi§3`).
const FIELD_12: u64 = 12;
const FIELD_16: u64 = 16;
const FIELD_20: u64 = 20;
const FIELD_24: u64 = 24;
const NEXT_PENDING: u64 = 32;
const NEXT_IOSB_STATUS: u64 = 36;
const NEXT_RESULT: u64 = 40;
/// Reply fields.
const REPLY_FIELD: u64 = 8;
const REPLY_NEXT: u64 = 40;
const REPLY_CLIENT_TID: u64 = 44;
const REPLY_CLIENT_THREAD: u64 = 48;
const REPLY_IN_SIZE: u64 = 56;
/// Handle values naming the calling process and thread.
const CURRENT_PROCESS: u32 = 0xffff_ffff;
const CURRENT_THREAD: u32 = 0xffff_fffe;

/// Object name of `create_device`: UTF-16LE `units` under the directory
/// `root` names, or absolute. `None` for an unnamed device. # C: O(name)
pub(super) fn device_name(root: Option<&str>, units: &[u8]) -> Result<Option<alloc::string::String>, u32> {
    if units.is_empty() { return Ok(None); }
    if units.len() % 2 != 0 { return Err(STATUS_OBJECT_NAME_INVALID); }
    let words = units.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    let name: alloc::string::String = char::decode_utf16(words).collect::<Result<_, _>>().map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
    match root {
        None if !name.starts_with('\\') => Err(STATUS_OBJECT_PATH_SYNTAX_BAD),
        None => Ok(Some(name)),
        Some(_) if name.starts_with('\\') => Err(STATUS_OBJECT_PATH_SYNTAX_BAD),
        Some(root) => Ok(Some(if root == "\\" { alloc::format!("\\{name}") } else { alloc::format!("{root}\\{name}") })),
    }
}

#[cfg(target_os = "oxide-kernel")]
mod kernel {
    use alloc::{sync::Arc, vec::Vec};
    use sched::nt_object::{NtHandle, NtHandleTable, NtObject, NtObjectType};
    use sched::nt_object::driver::{HostAnswer, KernelRef, NextRequest, NtDeviceManager, PumpHost};
    use super::*;

    fn read32(args: u64, at: u64) -> Result<u32, u64> { uaccess::get_user_u32(args + at).map_err(|_| STATUS_INVALID_PARAMETER) }
    fn read64(args: u64, at: u64) -> Result<u64, u64> { uaccess::get_user_u64(args + at).map_err(|_| STATUS_INVALID_PARAMETER) }

    /// Object behind handle `raw`, the calling process and thread included.
    fn object(cur: &sched::Task, table: &NtHandleTable, raw: u32) -> Result<Arc<NtObject>, u64> {
        match raw {
            CURRENT_PROCESS => cur.thread_group.leader_task().map(|task| sched::nt_object::process_object(&task)).ok_or(STATUS_INVALID_HANDLE),
            CURRENT_THREAD => sched::registry::lookup(cur.tid).map(|task| sched::nt_object::thread_object(&task)).ok_or(STATUS_INVALID_HANDLE),
            _ => table.get(NtHandle::from_raw(raw), 0).ok_or(STATUS_INVALID_HANDLE),
        }
    }

    fn manager(cur: &sched::Task, table: &NtHandleTable, raw: u32) -> Result<Arc<NtDeviceManager>, u64> {
        let object = object(cur, table, raw)?;
        object.device_manager().cloned().ok_or(STATUS_OBJECT_TYPE_MISMATCH)
    }

    fn put_handle(table: &NtHandleTable, args: u64, object: Arc<NtObject>, access: u32, flags: u32) -> u64 {
        let Some(handle) = table.insert(object, access) else { return STATUS_NO_MEMORY; };
        if flags != 0 && table.set_flags(handle, flags).is_none() { let _ = table.close(handle); return STATUS_INVALID_HANDLE; }
        if uaccess::put_user_u32(args + REPLY_FIELD, handle.raw()).is_err() { let _ = table.close(handle); return STATUS_INVALID_PARAMETER; }
        STATUS_SUCCESS
    }

    /// One driver-host request (`is_device_request`). # Sleeps: no
    /// # C: O(request data + N_map + N_queue)
    pub(in super::super) fn dispatch(request: u32, args: u64, request_size: u32) -> u64 {
        let Some(cur) = sched::live::current() else { return server_reply(args, STATUS_INVALID_PARAMETER); };
        let table = cur.thread_group.nt_handles();
        let status = match request {
            SERVER_REQ_CREATE_DEVICE_MANAGER => (|| {
                let attributes = read32(args, FIELD_16)?;
                let access = read32(args, FIELD_12)?;
                Ok(put_handle(&table, args, NtDeviceManager::create_object(), access, wine_handle_flags(attributes)))
            })(),
            SERVER_REQ_CREATE_DEVICE => (|| {
                let (rootdir, user_ptr, raw) = (read32(args, FIELD_12)?, read64(args, FIELD_16)?, read32(args, FIELD_24)?);
                let manager = manager(cur, &table, raw)?;
                let root = if rootdir == 0 { None } else {
                    let directory = object(cur, &table, rootdir)?;
                    if directory.kind() != NtObjectType::Directory { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
                    Some(sched::nt_object::directory_path(&directory).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?)
                };
                let units = super::super::console::request_data(args, request_size)?;
                let name = device_name(root.as_deref(), &units).map_err(u64::from)?;
                Ok(manager.create_device(name.as_deref(), user_ptr).map_or_else(u64::from, |()| STATUS_SUCCESS))
            })(),
            SERVER_REQ_DELETE_DEVICE => (|| {
                let manager = manager(cur, &table, read32(args, FIELD_12)?)?;
                Ok(manager.delete_device(read64(args, FIELD_16)?).map_or_else(u64::from, |()| STATUS_SUCCESS))
            })(),
            SERVER_REQ_GET_NEXT_DEVICE_REQUEST => return next_request(cur, &table, args, request_size),
            SERVER_REQ_SET_IRP_RESULT => (|| {
                let (raw, status, size) = (read32(args, FIELD_12)?, read32(args, FIELD_16)?, read32(args, FIELD_20)?);
                let object = object(cur, &table, raw)?;
                let irp = object.irp().cloned().ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
                let data = super::super::console::request_data(args, request_size)?;
                NtDeviceManager::set_irp_result(&irp, status, &data, u64::from(size));
                drop(object);
                let _ = crate::nt_dispatch::close_native_handle(&table, raw);
                Ok(STATUS_SUCCESS)
            })(),
            SERVER_REQ_GET_KERNEL_OBJECT_PTR => (|| {
                let manager = manager(cur, &table, read32(args, FIELD_12)?)?;
                let target = object(cur, &table, read32(args, FIELD_16)?)?;
                let user_ptr = manager.kernel_ptr(&target);
                uaccess::put_user_u64(args + REPLY_FIELD, user_ptr).map_err(|_| STATUS_INVALID_PARAMETER)?;
                Ok(STATUS_SUCCESS)
            })(),
            SERVER_REQ_SET_KERNEL_OBJECT_PTR => (|| {
                let (raw_manager, raw, user_ptr) = (read32(args, FIELD_12)?, read32(args, FIELD_16)?, read64(args, FIELD_24)?);
                let manager = manager(cur, &table, raw_manager)?;
                let target = object(cur, &table, raw)?;
                Ok(manager.set_kernel_ptr(&target, user_ptr).map_or_else(u64::from, |()| STATUS_SUCCESS))
            })(),
            SERVER_REQ_GRAB_KERNEL_OBJECT | SERVER_REQ_RELEASE_KERNEL_OBJECT => (|| {
                let manager = manager(cur, &table, read32(args, FIELD_12)?)?;
                let user_ptr = read64(args, FIELD_16)?;
                let done = if request == SERVER_REQ_GRAB_KERNEL_OBJECT { manager.grab(user_ptr) } else { manager.release(user_ptr) };
                Ok(done.map_or_else(u64::from, |()| STATUS_SUCCESS))
            })(),
            SERVER_REQ_GET_KERNEL_OBJECT_HANDLE => (|| {
                let (raw, user_ptr, access) = (read32(args, FIELD_12)?, read64(args, FIELD_16)?, read32(args, FIELD_24)?);
                let manager = manager(cur, &table, raw)?;
                let object = match manager.kernel_target(user_ptr).map_err(u64::from)? {
                    KernelRef::Object(object) => object,
                    KernelRef::Thread(task) => sched::nt_object::thread_object(&task),
                    KernelRef::Process(group) => sched::nt_object::process_object(&group.leader_task().ok_or(STATUS_INVALID_HANDLE)?),
                };
                Ok(put_handle(&table, args, object, access, 0))
            })(),
            _ => Err(STATUS_NOT_IMPLEMENTED),
        };
        server_reply(args, status.unwrap_or_else(|status| status))
    }

    fn next_request(cur: &sched::Task, table: &NtHandleTable, args: u64, request_size: u32) -> u64 {
        let fields = (|| Ok::<_, u64>((read32(args, FIELD_12)?, read32(args, FIELD_16)?, read32(args, FIELD_20)?, read64(args, FIELD_24)?,
            read32(args, NEXT_PENDING)?, read32(args, NEXT_IOSB_STATUS)?, read32(args, NEXT_RESULT)?,
            read32(args, SERVER_REPLY_SIZE)?, read64(args, SERVER_REPLY_DATA)?)))();
        let Ok((raw, prev, status, user_ptr, pending, iosb_status, result, reply_max, reply_data)) = fields else { return server_reply(args, STATUS_INVALID_PARAMETER); };
        let manager = match manager(cur, table, raw) { Ok(manager) => manager, Err(status) => return server_reply(args, status) };
        let data: Vec<u8> = match super::super::console::request_data(args, request_size) { Ok(data) => data, Err(status) => return server_reply(args, status) };
        let prev = if prev == 0 { None } else { Some(NtHandle::from_raw(prev)) };
        let answer = HostAnswer { prev, status, user_ptr, pending: pending != 0, iosb_status, result, data: &data };
        let host = PumpHost { table, thread: cur, reply_max: if reply_data == 0 { 0 } else { reply_max as usize } };
        let next = manager.next_request(answer, host);
        match next {
            NextRequest::Request { params, next, client_tid, client_thread, in_size, input } => {
                let written = uaccess::copy_to_user(args + REPLY_FIELD, &params).is_ok()
                    && uaccess::put_user_u32(args + REPLY_NEXT, next).is_ok()
                    && uaccess::put_user_u32(args + REPLY_CLIENT_TID, client_tid).is_ok()
                    && uaccess::put_user_u64(args + REPLY_CLIENT_THREAD, client_thread).is_ok()
                    && uaccess::put_user_u32(args + REPLY_IN_SIZE, in_size).is_ok()
                    && (input.is_empty() || uaccess::copy_to_user(reply_data, &input).is_ok())
                    && uaccess::put_user_u32(args + SERVER_REPLY_DATA_SIZE, input.len() as u32).is_ok()
                    && uaccess::put_user_u32(args, STATUS_SUCCESS as u32).is_ok();
                if written { STATUS_SUCCESS } else { STATUS_INVALID_PARAMETER }
            }
            NextRequest::Overflow { in_size } => {
                let status = u64::from(sched::nt_object::driver::uapi::STATUS_BUFFER_OVERFLOW);
                let _ = uaccess::put_user_u32(args + REPLY_IN_SIZE, in_size);
                server_reply(args, status)
            }
            NextRequest::Pending => server_reply(args, u64::from(sched::nt_object::driver::uapi::STATUS_PENDING)),
            NextRequest::Error(status) => server_reply(args, u64::from(status)),
        }
    }
}

#[cfg(target_os = "oxide-kernel")]
pub(super) use kernel::dispatch;
