//! Native NT I/O completion-port operations.

#![cfg(target_os = "oxide-kernel")]

use syscall::nt::{NtCall, NtService};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_TIMEOUT: u64 = 0x0000_0102;
/// A remover whose port lost its last handle while it waited.
const STATUS_ABANDONED_WAIT_0: u64 = 0x0000_0080;
use crate::nt_access::{IO_COMPLETION, IO_COMPLETION_MODIFY_STATE, IO_COMPLETION_QUERY_STATE};

pub fn dispatch(call: NtCall) -> Option<u64> {
    if call.service == NtService::NtRemoveIoCompletionEx { return Some(remove_io_completion_ex(call)); }
    if call.service == NtService::RtlSetIoCompletionCallback { return Some(set_io_callback(call)); }
    if call.service == NtService::CreateIoCompletion { return Some(create_io_completion(call)); }
    if call.service == NtService::SetIoCompletion { return Some(set_io_completion(call)); }
    if call.service == NtService::RemoveIoCompletion { return Some(remove_io_completion(call)); }
    if call.service == NtService::NtQueryIoCompletion { return Some(query_io_completion(call)); }
    None
}

/// Create one completion port. The object attributes are the third argument
/// and the concurrent-thread count the fourth; reading the count from the
/// attributes pointer made every port's concurrency an address.
/// # C: O(1)
fn create_io_completion(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() || call.args.a0 == 0 { return STATUS_INVALID_PARAMETER; }
    let Some(granted_access) = IO_COMPLETION.grant(crate::nt_obj_sig::ulong(call.args.a1)) else { return STATUS_INVALID_PARAMETER; };
    let table = cur.thread_group.nt_handles();
    let object = table.new_completion_port(crate::nt_obj_sig::ulong(call.args.a3));
    crate::nt_named_object::create(&table, call.args.a2, call.args.a0, object, granted_access)
}

/// Post one completion packet from the five-argument service shape. The key,
/// value and byte count are pointer-width scalars and the status a 32-bit
/// `NTSTATUS`; reading them from a record the caller never built refused
/// every post.
/// # C: O(1)
fn set_io_completion(call: NtCall) -> u64 {
    let request = crate::nt_obj_sig::set_io_completion([call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4]);
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(request.handle);
    let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::CompletionPort), IO_COMPLETION_MODIFY_STATE) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(port) = object.completion() else { return STATUS_INVALID_HANDLE; };
    port.post(sched::nt_object::NtCompletionPacket { key: request.key, overlapped: request.value,
        status: request.status, information: request.information });
    STATUS_SUCCESS
}

/// Remove one completion packet into the caller's two scalar outputs and its
/// status block. A null timeout waits without a deadline; a timeout of zero
/// polls. The status block carries the status first and the byte count in the
/// pointer-width word after it.
/// # C: O(1) plus the wait
fn remove_io_completion(call: NtCall) -> u64 {
    let request = crate::nt_obj_sig::remove_io_completion([call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4]);
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() || request.key == 0 || request.value == 0 || request.io == 0 { return STATUS_INVALID_PARAMETER; }
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(request.handle);
    let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::CompletionPort), IO_COMPLETION_MODIFY_STATE) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(port) = object.completion() else { return STATUS_INVALID_HANDLE; };
    let deadline = if request.timeout == 0 { 0 } else {
        let Ok(timeout) = syscall::UserPtr::<i64>::new(request.timeout) else { return STATUS_INVALID_PARAMETER; };
        match crate::nt_dispatch::wait_deadline(Some(timeout)) { Ok(value) => value, Err(status) => return status }
    };
    let epoch = port.epoch();
    let packet = if let Some(packet) = port.try_remove() { packet } else {
        // SAFETY: the completion port remains alive through the wait and owns the scheduler wait list used by this predicate.
        let outcome = unsafe { port.wait(epoch, deadline, timekeeper::monotonic_ns) };
        if outcome == sched::nt_object::PortWait::TimedOut { return STATUS_TIMEOUT; }
        let Some(packet) = port.try_remove() else {
            return if port.abandoned_since(epoch) { STATUS_ABANDONED_WAIT_0 } else { STATUS_TIMEOUT };
        };
        packet
    };
    if uaccess::put_user_u64(request.key, packet.key).is_err()
        || uaccess::put_user_u64(request.value, packet.overlapped).is_err()
        || uaccess::put_user_u64(request.io, packet.status as u64).is_err()
        || put_user_u64_at(request.io, 8, packet.information).is_err() { return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

fn remove_io_completion_ex(call: NtCall) -> u64 {
    // The count is a `ULONG` frame word and the alertable flag one byte of
    // another; the count is the caller's array capacity, so no cap of this
    // adapter's own may refuse it.
    let request = crate::nt_obj_sig::remove_io_completion_ex([call.args.a0, call.args.a1, call.args.a2,
        call.args.a3, call.args.a4, call.args.a5]);
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() || request.info == 0 || request.written == 0 || request.count == 0 { return STATUS_INVALID_PARAMETER; }
    let mut removed = 0;
    let status = remove_packets(&cur, &request, &mut removed);
    // The entry count is written on every outcome past the count check, and
    // is never zero: a failed or timed-out remove reports one entry.
    if uaccess::put_user_u32(request.written, crate::nt_obj_sig::removed_entries(removed)).is_err() { return STATUS_INVALID_PARAMETER; }
    status
}

/// Remove up to `request.count` packets into the caller's entry array;
/// `removed` counts the entries written. # Sleeps: yes
fn remove_packets(cur: &sched::Task, request: &crate::nt_obj_sig::RemoveIoCompletionEx, removed: &mut u32) -> u64 {
    const STATUS_USER_APC: u64 = 0x0000_00c0;
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(request.handle);
    let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::CompletionPort), IO_COMPLETION_MODIFY_STATE) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(port) = object.completion() else { return STATUS_INVALID_HANDLE; };
    let deadline = if request.timeout == 0 { 0 } else {
        let Ok(timeout) = syscall::UserPtr::<i64>::new(request.timeout) else { return STATUS_INVALID_PARAMETER; };
        match crate::nt_dispatch::wait_deadline(Some(timeout)) { Ok(value) => value, Err(status) => return status }
    };
    let epoch = port.epoch();
    let mut packets = alloc::vec::Vec::new();
    while packets.len() < request.count as usize {
        if let Some(packet) = port.try_remove() { packets.push(packet); continue; }
        if !packets.is_empty() { break; }
        // An alertable remover also wakes for a user APC queued while it sleeps.
        let outcome = if request.alertable {
            // SAFETY: the completion port remains alive through the wait and owns the scheduler wait list used by this predicate.
            unsafe { port.wait_alertable(epoch, deadline, timekeeper::monotonic_ns, || cur.nt_apc_queue.has_pending()) }
        } else {
            // SAFETY: the completion port remains alive through the wait and owns the scheduler wait list used by this predicate.
            unsafe { port.wait(epoch, deadline, timekeeper::monotonic_ns) }
        };
        if outcome == sched::nt_object::PortWait::UserApc && cur.nt_apc_queue.request_delivery() { return STATUS_USER_APC; }
        if outcome == sched::nt_object::PortWait::TimedOut { return STATUS_TIMEOUT; }
        let Some(packet) = port.try_remove() else {
            return if port.abandoned_since(epoch) { STATUS_ABANDONED_WAIT_0 } else { STATUS_TIMEOUT };
        };
        packets.push(packet);
    }
    for (index, packet) in packets.iter().enumerate() {
        let Some(base) = request.info.checked_add(index as u64 * 32) else { return STATUS_INVALID_PARAMETER; };
        if uaccess::put_user_u64(base, packet.key).is_err()
            || put_user_u64_at(base, 8, packet.overlapped).is_err()
            || put_user_u64_at(base, 16, packet.status as u64).is_err()
            || put_user_u64_at(base, 24, packet.information).is_err() { return STATUS_INVALID_PARAMETER; }
    }
    *removed = packets.len() as u32;
    STATUS_SUCCESS
}

/// `NtQueryIoCompletion(handle, class, buffer, length, return_length)`: the
/// basic class reports the queued packet count in one `ULONG`. The size is
/// reported before the length is judged; the handle is judged only for an
/// exact length. # C: O(1)
fn query_io_completion(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let (buffer, length, return_length) = (call.args.a2, crate::nt_obj_sig::ulong(call.args.a3), call.args.a4);
    let class = match crate::nt_completion_query::admit(crate::nt_obj_sig::ulong(call.args.a1), buffer, length) { Ok(class) => class, Err(status) => return status };
    if return_length != 0 && uaccess::put_user_u32(return_length, crate::nt_completion_query::BASIC_INFORMATION_SIZE).is_err() { return crate::nt_completion_query::STATUS_ACCESS_VIOLATION; }
    if let Some(status) = crate::nt_completion_query::length_status(class, length) { return status; }
    let table = cur.thread_group.nt_handles();
    let native = sched::nt_object::NtHandle::from_raw(crate::nt_obj_sig::ulong(call.args.a0));
    let object = match table.get_checked(native, Some(sched::nt_object::NtObjectType::CompletionPort), IO_COMPLETION_QUERY_STATE) { Ok(object) => object, Err(error) => return u64::from(error.status()) };
    let Some(port) = object.completion() else { return crate::nt_completion_query::STATUS_OBJECT_TYPE_MISMATCH; };
    if uaccess::put_user_u32(buffer, port.depth().min(u32::MAX as usize) as u32).is_err() { return crate::nt_completion_query::STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}

fn set_io_callback(call: NtCall) -> u64 {
    if call.args.a0 > u32::MAX as u64 || call.args.a1 == 0 || call.args.a2 != 0 { return STATUS_INVALID_PARAMETER; }
    let Some(cur) = sched::live::current() else { return STATUS_INVALID_PARAMETER; };
    if !cur.is_nt_personality() { return STATUS_INVALID_PARAMETER; }
    let handle = sched::nt_object::NtHandle::from_raw(call.args.a0 as u32);
    let table = cur.thread_group.nt_handles();
    let Some(file) = table.get(handle, 0) else { return STATUS_INVALID_HANDLE; };
    if file.file().is_none() && file.pipe_endpoint().is_none() { return STATUS_INVALID_HANDLE; }
    let port = if let Some(port) = cur.thread_group.nt_io_completion.lock().clone() { port } else {
        let Some(port) = table.new_completion_port(0).completion() else { return STATUS_INVALID_PARAMETER; };
        *cur.thread_group.nt_io_completion.lock() = Some(port.clone()); port
    };
    if file.bind_file_completion(port, call.args.a1).is_err() { return STATUS_INVALID_PARAMETER; }
    STATUS_SUCCESS
}

fn put_user_u64_at(address: u64, offset: u64, value: u64) -> Result<(), ()> {
    let address = address.checked_add(offset).ok_or(())?;
    uaccess::put_user_u64(address, value).map_err(|_| ())
}
