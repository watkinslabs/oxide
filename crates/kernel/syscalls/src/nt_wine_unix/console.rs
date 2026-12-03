//! `get_next_console_request`: the console host's request pump, decoded
//! from the server-call record and answered by the console session that
//! the host's server handle names.

use super::*;

/// Request fields after the handle.
const SERVER_CONSOLE_SIGNAL: u64 = 16;
const SERVER_CONSOLE_READ: u64 = 20;
const SERVER_CONSOLE_STATUS: u64 = 24;
/// Reply fields: variable-data size, then code, output id and out size.
const SERVER_REPLY_DATA_SIZE: u64 = 4;
const SERVER_REPLY_CODE: u64 = 8;
const SERVER_REPLY_OUTPUT: u64 = 12;
const SERVER_REPLY_OUT_SIZE: u64 = 16;
/// Caller's variable-reply buffer pointer in the request record.
const SERVER_REPLY_DATA: u64 = 72;
/// Request variable-data vectors: count of entries and their stride.
const SERVER_DATA_MAX: u32 = 5;
const SERVER_DATA_STRIDE: u64 = 16;
/// Largest host answer one call carries, as for buffered device control.
const CONSOLE_ANSWER_MAX: u32 = 16 * 1024 * 1024;

/// Offsets of request data vector `index`'s pointer and size. # C: O(1)
pub(super) const fn data_vector(index: u32) -> (u64, u64) {
    (SERVER_DATA_ZERO_PTR + index as u64 * SERVER_DATA_STRIDE, SERVER_DATA_ZERO_SIZE + index as u64 * SERVER_DATA_STRIDE)
}

#[cfg(target_os = "oxide-kernel")]
fn request_data(args: u64, request_size: u32) -> Result<alloc::vec::Vec<u8>, u64> {
    let count = uaccess::get_user_u32(args + SERVER_DATA_COUNT).map_err(|_| STATUS_INVALID_PARAMETER)?;
    if count > SERVER_DATA_MAX || request_size > CONSOLE_ANSWER_MAX { return Err(STATUS_INVALID_PARAMETER); }
    let mut data = alloc::vec::Vec::with_capacity(request_size as usize);
    for index in 0..count {
        let (ptr_at, size_at) = data_vector(index);
        let ptr = uaccess::get_user_u64(args + ptr_at).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let size = uaccess::get_user_u32(args + size_at).map_err(|_| STATUS_INVALID_PARAMETER)? as usize;
        if data.len() + size > request_size as usize { return Err(STATUS_INVALID_PARAMETER); }
        let start = data.len();
        data.resize(start + size, 0);
        if size != 0 && uaccess::copy_from_user(&mut data[start..], ptr).is_err() { return Err(STATUS_INVALID_PARAMETER); }
    }
    if data.len() != request_size as usize { return Err(STATUS_INVALID_PARAMETER); }
    Ok(data)
}

#[cfg(target_os = "oxide-kernel")]
fn reply(args: u64, status: u32, fields: [u32; 3], data: &[u8]) -> u64 {
    let written = uaccess::put_user_u32(args, status).is_ok()
        && uaccess::put_user_u32(args + SERVER_REPLY_DATA_SIZE, data.len() as u32).is_ok()
        && uaccess::put_user_u32(args + SERVER_REPLY_CODE, fields[0]).is_ok()
        && uaccess::put_user_u32(args + SERVER_REPLY_OUTPUT, fields[1]).is_ok()
        && uaccess::put_user_u32(args + SERVER_REPLY_OUT_SIZE, fields[2]).is_ok();
    if written { u64::from(status) } else { STATUS_INVALID_PARAMETER }
}

#[cfg(target_os = "oxide-kernel")]
pub(super) fn next_console_request(args: u64, request_size: u32) -> u64 {
    use sched::nt_object::condrv::{ConDrvHostReply, ConDrvNext, ConDrvObject};
    let read = |offset: u64| uaccess::get_user_u32(args + offset).map_err(|_| STATUS_INVALID_PARAMETER);
    let fields = (read(SERVER_HANDLE), read(SERVER_CONSOLE_SIGNAL), read(SERVER_CONSOLE_READ), read(SERVER_CONSOLE_STATUS), read(SERVER_REPLY_SIZE));
    let (Ok(handle), Ok(signal), Ok(read_flag), Ok(status), Ok(reply_max)) = fields else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let Ok(reply_data) = uaccess::get_user_u64(args + SERVER_REPLY_DATA) else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let answer = match request_data(args, request_size) { Ok(data) => data, Err(status) => return server_reply(args, status) };
    let Some(cur) = sched::live::current() else { return server_reply(args, STATUS_INVALID_PARAMETER); };
    let table = cur.thread_group.nt_handles();
    let Some(object) = table.get(sched::nt_object::NtHandle::from_raw(handle), 0) else { return server_reply(args, STATUS_INVALID_HANDLE); };
    let Some(ConDrvObject::Server(server)) = object.condrv() else { return server_reply(args, STATUS_OBJECT_TYPE_MISMATCH); };
    let next = server.session().next_request(cur.tid, ConDrvHostReply { signal: signal != 0, read: read_flag != 0, status,
        output: &answer, reply_max: if reply_data == 0 { 0 } else { reply_max as usize } });
    match next {
        ConDrvNext::Request { code, output, out_size, input } => {
            if !input.is_empty() && uaccess::copy_to_user(reply_data, &input).is_err() { return server_reply(args, STATUS_INVALID_PARAMETER); }
            reply(args, STATUS_SUCCESS as u32, [code, output, out_size], &input)
        }
        ConDrvNext::Completed => reply(args, STATUS_SUCCESS as u32, [0; 3], &[]),
        ConDrvNext::Pending => reply(args, sched::nt_object::condrv::STATUS_PENDING, [0; 3], &[]),
        ConDrvNext::Overflow { in_size } => reply(args, sched::nt_object::condrv::STATUS_BUFFER_OVERFLOW, [0, 0, in_size], &[]),
        ConDrvNext::Error(status) => reply(args, status, [0; 3], &[]),
    }
}

#[cfg(not(target_os = "oxide-kernel"))]
pub(super) fn next_console_request(_args: u64, _request_size: u32) -> u64 { STATUS_INVALID_PARAMETER }
