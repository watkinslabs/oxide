//! Native named-pipe services: the ABI shim over the scheduler-owned pipe
//! state (`sched::nt_object::pipe`). Names resolve through the object
//! namespace; every operation is issued and reported by `nt_pipe_io`.

#![cfg(target_os = "oxide-kernel")]

use alloc::{string::String, sync::Arc, vec::Vec};
use sched::nt_object::{pipe_uapi::*, IoCancel, NtIoIssuer, NtObject, NtPipeConfig, NtPipeEndpoint, NtPipeWait};
use syscall::nt::NtCall;

use crate::nt_io_report::IoReport;
use crate::nt_pipe_io::{issue, user_bytes, Deadline};
use crate::nt_pipe_name::{classify, wait_request, PipeTarget};

const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xc000_0035;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
/// `FILE_PIPE_PEEK_BUFFER` header before the data.
const PEEK_HEADER: usize = 16;
const MAX_PIPE_IO: usize = 16 * 1024 * 1024;
const ATTRIBUTES_ROOT: u64 = 8;
const ATTRIBUTES_NAME: u64 = 16;
/// Longest connection attribute name read from the caller.
const MAX_ATTRIBUTE_NAME: usize = 64;

/// The root directory's path and the name `attrs` carries: a root handle
/// names an object directory or the pipe device's root directory.
/// # C: O(path)
pub(crate) fn open_name(cur: &sched::Task, attrs: u64) -> Option<(Option<String>, String)> {
    let root = uaccess::get_user_u64(attrs.checked_add(ATTRIBUTES_ROOT)?).ok()?;
    let name = crate::nt_directory::read_name(uaccess::get_user_u64(attrs.checked_add(ATTRIBUTES_NAME)?).ok()?)?;
    let root_path: Option<String> = if root == 0 { None } else {
        if root > u32::MAX as u64 { return None; }
        let object = cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(root as u32), 0)?;
        // Names resolve below the pipe device's root directory, not below a
        // device opened itself.
        match object.fs_device() {
            Some(sched::nt_object::NtFsDevice::NamedPipeRoot) => Some(String::from(NAMED_PIPE_DEVICE)),
            Some(_) => return None,
            None => Some(sched::nt_object::directory_path(&object)?),
        }
    };
    Some((root_path, name))
}

/// Resolve `attrs` onto the named-pipe device, if it names it. # C: O(path × links)
fn target(cur: &sched::Task, attrs: u64) -> Option<PipeTarget> {
    let (root_path, name) = open_name(cur, attrs)?;
    classify(root_path.as_deref(), &name, |path| sched::nt_object::resolve_symbolic_links(path).ok())
}

/// The root handle of a record that names nothing (`Some(0)` for no root
/// either); `None` when the record carries a name. # C: O(1)
pub(crate) fn nameless_root(attrs: u64) -> Option<u64> {
    let name = uaccess::get_user_u64(attrs.checked_add(ATTRIBUTES_NAME)?).ok()?;
    let length = if name == 0 { 0 } else { uaccess::get_user_u32(name).ok()? & 0xffff };
    if length != 0 { return None; }
    uaccess::get_user_u64(attrs.checked_add(ATTRIBUTES_ROOT)?).ok()
}

fn put_handle(cur: &sched::Task, output: u64, object: Arc<NtObject>, desired: u32, flags: u32) -> u32 {
    let table = cur.thread_group.nt_handles();
    let Some(handle) = table.insert(object, crate::nt_file_policy::granted_access(desired)) else { return STATUS_INVALID_PARAMETER; };
    let _ = table.set_flags(handle, flags);
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}

/// `NtCreateNamedPipeFile`. # C: O(N_namespace)
pub(crate) fn create(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return u64::from(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return u64::from(STATUS_INVALID_PARAMETER); }
    let mut tail = [0u64; 8];
    for (index, slot) in tail.iter_mut().enumerate() {
        let Some(value) = crate::nt_dispatch::stack_argument(6 + index) else { return u64::from(STATUS_INVALID_PARAMETER); };
        *slot = value;
    }
    let args = [call.args.a0, call.args.a1, call.args.a2, call.args.a3, call.args.a4, call.args.a5];
    let Some(request) = crate::nt_file_sig::named_pipe_create(args, tail) else { return u64::from(STATUS_INVALID_PARAMETER); };
    // The handle is cleared and the attributes admitted (a record is
    // required) before the pipe parameters are read.
    if let Err(status) = crate::nt_named_object::clear_handle(request.handle_out) { return status; }
    if request.attributes == 0 { return u64::from(STATUS_INVALID_PARAMETER); }
    match crate::nt_named_object::read_attributes(request.attributes) {
        Ok(attrs) => if let Err(status) = crate::nt_named_create::admit_attributes(attrs, false) { return status; },
        Err(status) => return status,
    }
    let timeout_100ns = if request.timeout == 0 { 0 } else {
        match uaccess::get_user_u64(request.timeout) { Ok(value) => value as i64, Err(_) => return u64::from(STATUS_ACCESS_VIOLATION) }
    };
    let config = NtPipeConfig { pipe_type: request.pipe_type, read_mode: request.read_mode,
        completion_mode: request.completion_mode, max_instances: request.max_instances, inbound_quota: request.inbound_quota,
        outbound_quota: request.outbound_quota, timeout_100ns, sharing: request.sharing };
    if let Err(status) = config.admit(request.access) { return u64::from(status); }
    let sd = match crate::nt_named_object::read_attributes(request.attributes).and_then(crate::nt_named_object::creation_descriptor) {
        Ok(sd) => sd, Err(status) => return status,
    };
    // A pipe with no name still needs a root directory; it is published
    // under no name and reached only through its server end.
    let admitted = match nameless_root(request.attributes) {
        Some(0) => return crate::nt_directory_abi::STATUS_OBJECT_PATH_SYNTAX_BAD,
        Some(root) => match cur.thread_group.nt_handles().get_checked(sched::nt_object::NtHandle::from_raw(root as u32), None, 0) {
            Err(error) => return u64::from(error.status()),
            Ok(_) => sched::nt_object::create_unnamed_pipe(config, request.disposition).map(|pipe| (pipe, true)),
        },
        None => match target(cur, request.attributes) {
            Some(PipeTarget::Pipe(path)) => sched::nt_object::create_pipe_instance(&path, config, request.disposition),
            _ => return u64::from(STATUS_OBJECT_NAME_INVALID),
        },
    };
    let (pipe, created) = match admitted { Ok(admitted) => admitted, Err(status) => return u64::from(status) };
    // A new pipe stores its creator's descriptor; a further instance leaves it.
    if let (true, Some(sd)) = (created, sd.as_ref()) {
        pipe.security().store(sd, crate::nt_named_create::ALL_PARTS, Some(&sched::nt_object::process_token(cur).subject()));
    }
    let endpoint = NtPipeEndpoint::server(pipe.start_instance(), request.options);
    endpoint.set_process(sched::nt_cid::process_id(&cur.thread_group));
    let object = cur.thread_group.nt_handles().new_named_pipe_endpoint(endpoint);
    // `CreatePipe` with an inheritable security attribute marks the server
    // (read) end inheritable through `OBJ_INHERIT`.
    let attributes = uaccess::get_user_u32(request.attributes + crate::nt_object_name::ATTRIBUTES_ATTRIBUTES).unwrap_or(0);
    let status = put_handle(cur, request.handle_out, object, request.access, crate::nt_named_create::handle_flags(attributes));
    if status != STATUS_SUCCESS { return u64::from(status); }
    if request.io_status != 0 {
        crate::nt_file::write_io_status(request.io_status, u64::from(STATUS_SUCCESS), if created { FILE_CREATED } else { FILE_OPENED });
    }
    u64::from(STATUS_SUCCESS)
}

/// A file open naming the pipe device or one pipe: connect a client end, or
/// open the device itself. `None` for names off the device.
/// # C: O(N_namespace + listeners)
pub(crate) fn open(cur: &sched::Task, output: u64, desired: u32, attrs: u64, options: u32, rejects_existing: bool) -> Option<u64> {
    // An open naming nothing relative to a pipe's server end connects a
    // client to that pipe.
    if let Some(root) = nameless_root(attrs).filter(|root| *root != 0 && *root <= u32::MAX as u64) {
        let server = cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(root as u32), 0)?.pipe_endpoint()?;
        if server.side() != sched::nt_object::NtPipeSide::Server { return None; }
        return Some(u64::from(match NtPipeEndpoint::connect(server.pipe(), desired, options) {
            Ok(endpoint) => {
                endpoint.set_process(sched::nt_cid::process_id(&cur.thread_group));
                put_handle(cur, output, cur.thread_group.nt_handles().new_named_pipe_endpoint(endpoint), desired, 0)
            }
            Err(status) => status,
        }));
    }
    // Nothing is named below a pipe end.
    if let Some(root) = uaccess::get_user_u64(attrs.checked_add(ATTRIBUTES_ROOT)?).ok().filter(|root| *root != 0 && *root <= u32::MAX as u64) {
        if cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(root as u32), 0).is_some_and(|object| object.pipe_endpoint().is_some()) {
            return Some(u64::from(STATUS_OBJECT_NAME_INVALID));
        }
    }
    let status = match target(cur, attrs)? {
        // The device itself opens as a file object, as the reference's
        // device file does, so its generic rights map as a file's.
        PipeTarget::Device { root } => {
            let kind = if root { sched::nt_object::NtFsDevice::NamedPipeRoot } else { sched::nt_object::NtFsDevice::NamedPipe };
            let device = cur.thread_group.nt_handles().new_fs_device_file(kind, options);
            put_handle(cur, output, device, desired, 0)
        }
        PipeTarget::Pipe(path) => match sched::nt_object::lookup_object(&path, sched::nt_object::NtObjectType::NamedPipe).and_then(|object| object.pipe()) {
            None => STATUS_OBJECT_NAME_NOT_FOUND,
            Some(_) if rejects_existing => STATUS_OBJECT_NAME_COLLISION,
            Some(pipe) => match NtPipeEndpoint::connect(&pipe, desired, options) {
                Ok(endpoint) => {
                    endpoint.set_process(sched::nt_cid::process_id(&cur.thread_group));
                    put_handle(cur, output, cur.thread_group.nt_handles().new_named_pipe_endpoint(endpoint), desired, 0)
                }
                Err(status) => status,
            },
        },
    };
    Some(u64::from(status))
}

/// `NtReadFile`/`NtWriteFile` on a pipe end. # Sleeps: yes (synchronous handles)
pub(crate) fn io(cur: &sched::Task, object: &Arc<NtObject>, endpoint: &NtPipeEndpoint, report: IoReport, length: usize, write: bool) -> u64 {
    if length > MAX_PIPE_IO { return u64::from(STATUS_INVALID_PARAMETER); }
    if write {
        let Some(data) = user_bytes(report.buffer, length) else { return u64::from(STATUS_ACCESS_VIOLATION); };
        return issue(cur, object, endpoint, IoReport { buffer: 0, ..report }, Deadline::NONE, |op| endpoint.write(data, op));
    }
    issue(cur, object, endpoint, report, Deadline::NONE, |op| endpoint.read(length, op))
}

/// `NtFlushBuffersFile` on a pipe end: it waits for the peer to drain even
/// on an overlapped handle. # Sleeps: yes
pub(crate) fn flush(cur: &sched::Task, object: &Arc<NtObject>, endpoint: &NtPipeEndpoint, io_status: u64) -> u64 {
    issue(cur, object, &crate::nt_pipe_io::Blocking(endpoint), IoReport { event: 0, apc: 0, apc_context: 0, io_status, buffer: 0 }, Deadline::NONE, |op| endpoint.flush(op))
}

/// `NtCancelIoFile` (`ex == false`) or `NtCancelIoFileEx`. # C: O(ops)
pub(crate) fn cancel(cur: &sched::Task, endpoint: &NtPipeEndpoint, ex: bool, io: Option<u64>) -> bool {
    let pid = cur.thread_group.leader_pid().tid;
    endpoint.cancel(if ex { IoCancel::Process { pid, io_status: io } } else { IoCancel::Thread { pid, tid: cur.tid } })
}

/// Pipe controls of `NtFsControlFile`; `None` when `object` is not a pipe
/// end or the pipe device. # Sleeps: yes (synchronous handles, `FSCTL_PIPE_WAIT`)
pub(crate) fn fs_control(cur: &sched::Task, object: &Arc<NtObject>, code: u32, report: IoReport,
                         input: u64, input_length: usize, output: u64, output_length: usize) -> Option<u64> {
    match object.fs_device() {
        Some(sched::nt_object::NtFsDevice::NamedPipeRoot) => return Some(u64::from(device_control(code, report, input, input_length, true))),
        Some(sched::nt_object::NtFsDevice::NamedPipe) => return Some(u64::from(device_control(code, report, input, input_length, false))),
        _ => {}
    }
    let endpoint = object.pipe_endpoint()?;
    let (status, data) = match code {
        FSCTL_PIPE_LISTEN => return Some(issue(cur, object, endpoint.as_ref(), IoReport { buffer: 0, ..report }, Deadline::NONE, |op| endpoint.listen(op))),
        FSCTL_PIPE_TRANSCEIVE => {
            if input_length > MAX_PIPE_IO || output_length > MAX_PIPE_IO { return Some(u64::from(STATUS_INVALID_PARAMETER)); }
            let Some(data) = user_bytes(input, input_length) else { return Some(u64::from(STATUS_ACCESS_VIOLATION)); };
            return Some(issue(cur, object, endpoint.as_ref(), IoReport { buffer: output, ..report }, Deadline::NONE, |op| endpoint.transceive(data, output_length, op)));
        }
        FSCTL_PIPE_DISCONNECT => (endpoint.disconnect(), Vec::new()),
        FSCTL_PIPE_IMPERSONATE => (impersonate(cur, endpoint.side()), Vec::new()),
        FSCTL_PIPE_PEEK => peek(&endpoint, output_length),
        FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE => {
            let Some(name) = user_bytes(input, input_length.min(MAX_ATTRIBUTE_NAME)) else { return Some(u64::from(STATUS_ACCESS_VIOLATION)); };
            match endpoint.connection_attribute(&name, output_length) { Ok(value) => (STATUS_SUCCESS, value.to_vec()), Err(status) => (status, Vec::new()) }
        }
        _ => (STATUS_NOT_SUPPORTED, Vec::new()),
    };
    Some(complete_now(cur, object, IoReport { buffer: output, ..report }, status, &data))
}

/// Report a control that completed before the service returns: an error
/// reports nothing; otherwise the output, status block, APC or port and
/// event are delivered as for any completion. The caller's event is reset
/// either way. # C: O(data)
fn complete_now(cur: &sched::Task, object: &Arc<NtObject>, report: IoReport, status: u32, data: &[u8]) -> u64 {
    let Some(delivery) = crate::nt_io_report::Delivery::new(cur, object, report) else { return u64::from(STATUS_INVALID_PARAMETER); };
    delivery.arm();
    if status & crate::nt_pipe_info::SEVERITY_ERROR == crate::nt_pipe_info::SEVERITY_ERROR { return u64::from(status); }
    // Output owed to a missing buffer faults as the copy to it would.
    if !data.is_empty() && report.buffer == 0 { return u64::from(STATUS_ACCESS_VIOLATION); }
    delivery.deliver_immediate(status, data.len() as u64, data);
    u64::from(status)
}

/// `FSCTL_PIPE_IMPERSONATE`: the server thread impersonates at the
/// impersonation level. The client identity is not carried across the pipe,
/// so the token is the server process's own (KI-1405). A client end does not
/// implement the control. # C: O(groups)
fn impersonate(cur: &sched::Task, side: sched::nt_object::NtPipeSide) -> u32 {
    if side != sched::nt_object::NtPipeSide::Server { return STATUS_NOT_SUPPORTED; }
    match sched::nt_object::process_token(cur).duplicate(false, sched::nt_object::SECURITY_IMPERSONATION, &[], &[]) {
        Ok(token) => { sched::nt_object::set_thread_token(cur, Some(Arc::new(token))); STATUS_SUCCESS }
        Err(_) => STATUS_ILLEGAL_FUNCTION,
    }
}

/// `FSCTL_PIPE_PEEK` record: `FILE_PIPE_PEEK_BUFFER` and the data. # C: O(data)
fn peek(endpoint: &NtPipeEndpoint, output_length: usize) -> (u32, Vec<u8>) {
    if output_length < PEEK_HEADER { return (STATUS_INFO_LENGTH_MISMATCH, Vec::new()); }
    let peek = match endpoint.peek(output_length.min(MAX_PIPE_IO) - PEEK_HEADER) { Ok(peek) => peek, Err(status) => return (status, Vec::new()) };
    let mut bytes = alloc::vec![0u8; PEEK_HEADER + peek.data.len()];
    bytes[0..4].copy_from_slice(&peek.state.to_le_bytes());
    bytes[4..8].copy_from_slice(&(peek.available.min(u32::MAX as usize) as u32).to_le_bytes());
    bytes[12..16].copy_from_slice(&(peek.message_length.min(u32::MAX as usize) as u32).to_le_bytes());
    bytes[PEEK_HEADER..].copy_from_slice(&peek.data);
    (peek.status, bytes)
}

/// Controls on the device: `FSCTL_PIPE_WAIT` on its root directory; the
/// device itself refuses it as it refuses a listen.
fn device_control(code: u32, report: IoReport, input: u64, input_length: usize, root: bool) -> u32 {
    let status = match code {
        FSCTL_PIPE_WAIT if root => {
            if input_length > MAX_PIPE_IO { return STATUS_INVALID_PARAMETER; }
            let Some(bytes) = user_bytes(input, input_length) else { return STATUS_ACCESS_VIOLATION; };
            match wait_request(&bytes) { Ok(request) => wait(&request.path, request.timeout), Err(status) => status }
        }
        FSCTL_PIPE_WAIT | FSCTL_PIPE_LISTEN | FSCTL_PIPE_IMPERSONATE => STATUS_ILLEGAL_FUNCTION,
        FSCTL_PIPE_DISCONNECT | FSCTL_PIPE_TRANSCEIVE => STATUS_PIPE_DISCONNECTED,
        FSCTL_PIPE_QUERY_CLIENT_PROCESS => STATUS_INVALID_PARAMETER,
        _ => STATUS_NOT_SUPPORTED,
    };
    if report.io_status != 0 { crate::nt_file::write_io_status(report.io_status, u64::from(status), 0); }
    status
}

/// Block until the named pipe has a listening instance. # Sleeps: yes
fn wait(path: &str, timeout: Option<i64>) -> u32 {
    let Some(pipe) = sched::nt_object::lookup_object(path, sched::nt_object::NtObjectType::NamedPipe).and_then(|object| object.pipe()) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if pipe.has_listener() { return STATUS_SUCCESS; }
    let timeout = timeout.unwrap_or(pipe.config().timeout_100ns);
    let deadline = crate::nt_timer::timer_deadline(timeout).unwrap_or(0);
    // SAFETY: native NT service in process context holding no pipe lock.
    match unsafe { pipe.wait_listener(deadline, timekeeper::monotonic_ns) } {
        NtPipeWait::Ready => STATUS_SUCCESS,
        NtPipeWait::TimedOut => STATUS_IO_TIMEOUT,
        NtPipeWait::Interrupted => STATUS_CANCELLED,
    }
}

/// The file information classes a pipe end answers, into `length` bytes at
/// `information`; `None` for other classes. `read_attributes` is whether the
/// handle holds `FILE_READ_ATTRIBUTES`. The status block carries the status
/// and the bytes written. # C: O(name + messages)
pub(crate) fn file_information(endpoint: &NtPipeEndpoint, class: u32, information: u64, length: u32, io_status: u64, read_attributes: bool) -> Option<u64> {
    use crate::nt_pipe_info as info;
    if !info::answers(class) { return None; }
    if let Err(status) = info::admit(class, length, read_attributes) { return Some(u64::from(status)); }
    let words = |words: &[u32]| -> alloc::vec::Vec<u8> { words.iter().flat_map(|word| word.to_le_bytes()).collect() };
    let (status, bytes) = match class {
        info::FILE_PIPE_INFORMATION => match endpoint.modes() { Ok(modes) => (STATUS_SUCCESS, words(&modes)), Err(status) => return Some(u64::from(status)) },
        _ => {
            let local = match endpoint.local_information() { Ok(local) => local, Err(status) => return Some(u64::from(status)) };
            match class {
                info::FILE_PIPE_LOCAL_INFORMATION => (STATUS_SUCCESS, words(&local)),
                info::FILE_NAME_INFORMATION => {
                    let Some(name) = sched::nt_object::published_pipe_name(endpoint.pipe()) else { return Some(u64::from(STATUS_PIPE_DISCONNECTED)); };
                    info::name_information(&name, length as usize)
                }
                _ => (STATUS_SUCCESS, info::standard_information(local[LOCAL_INBOUND_QUOTA], local[LOCAL_OUTBOUND_QUOTA], local[LOCAL_READ_AVAILABLE]).to_vec()),
            }
        }
    };
    if uaccess::copy_to_user(information, &bytes).is_err() { return Some(u64::from(STATUS_ACCESS_VIOLATION)); }
    crate::nt_file::write_io_status(io_status, u64::from(status), bytes.len() as u64);
    Some(u64::from(status))
}
/// The default classes (`nt_file_default_info`) for a pipe end, a mailslot
/// end or a device opened itself; `None` for other objects and classes.
/// # C: O(1)
pub(crate) fn default_information(table: &sched::nt_object::NtHandleTable, native: sched::nt_object::NtHandle, object: &NtObject,
                                  class: u32, information: u64, length: u32, io_status: u64) -> Option<u64> {
    use crate::nt_file_default_info as info;
    if !info::answers(class) { return None; }
    let (synchronous, alertable) = if let Some(endpoint) = object.pipe_endpoint() { (endpoint.synchronous(), endpoint.alertable()) }
        else if let Some(end) = object.mailslot_end() { (end.synchronous(), end.alertable()) }
        else if let Some(options) = object.fs_device_options() { (options & 0x30 != 0, options & 0x10 != 0) }
        else { return None; };
    let access = table.access(native).unwrap_or(0);
    let record = match info::encode(class, length, access, info::mode(synchronous, alertable), object.completion_modes()) {
        Ok(record) => record, Err(status) => return Some(u64::from(status)),
    };
    if uaccess::copy_to_user(information, &record).is_err() { return Some(u64::from(STATUS_ACCESS_VIOLATION)); }
    crate::nt_file::write_io_status(io_status, u64::from(STATUS_SUCCESS), record.len() as u64);
    Some(u64::from(STATUS_SUCCESS))
}

/// `ObjectNameInformation` of a pipe end (its pipe's path; an unpublished
/// pipe has none), a mailslot (its path) or a device opened itself (the
/// device, its root with a trailing separator); `None` for other objects,
/// a writer included. # C: O(N_pipes)
pub(crate) fn file_object_name(object: &NtObject) -> Option<Result<String, u32>> {
    if let Some(endpoint) = object.pipe_endpoint() {
        return Some(match sched::nt_object::published_pipe_name(endpoint.pipe()) {
            Some(name) => Ok(alloc::format!("{NAMED_PIPE_DEVICE}\\{name}")),
            None => Err(STATUS_OBJECT_PATH_INVALID),
        });
    }
    if let Some(device) = object.fs_device() {
        let mut name = String::from(device.path());
        if device == sched::nt_object::NtFsDevice::NamedPipeRoot { name.push('\\'); }
        return Some(Ok(name));
    }
    if object.mailslot_end().is_some_and(|end| end.reader().is_some()) { return sched::nt_object::object_name(object).map(Ok); }
    None
}
/// `STATUS_OBJECT_PATH_INVALID`: a pipe published under no name.
const STATUS_OBJECT_PATH_INVALID: u32 = 0xc000_0039;

/// Word positions in `FILE_PIPE_LOCAL_INFORMATION`.
const LOCAL_INBOUND_QUOTA: usize = 4;
const LOCAL_READ_AVAILABLE: usize = 5;
const LOCAL_OUTBOUND_QUOTA: usize = 6;
