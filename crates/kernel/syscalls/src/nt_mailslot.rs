//! Native mailslot services: the ABI shim over the scheduler-owned mailslot
//! (`sched::nt_object::mailslot`). Decisions live in `nt_mailslot_policy`;
//! reads are issued and reported by `nt_pipe_io`.

#![cfg(target_os = "oxide-kernel")]

use alloc::sync::Arc;
use sched::nt_object::{mailslot_uapi::*, NtFsDevice, NtHandle, NtMailslot, NtMailslotEnd, NtMailslotWriter, NtObject, NtObjectType,
    NtPipeIssued as Issued};
use syscall::nt::NtCall;

use crate::nt_io_report::IoReport;
use crate::nt_mailslot_policy::{self as policy, MailslotTarget};
use crate::nt_pipe_io::{issue, user_bytes, Deadline};

const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xc000_0035;
const STATUS_OBJECT_PATH_SYNTAX_BAD: u32 = 0xc000_003b;
const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc000_0024;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
/// Largest message one write queues.
const MAX_MAILSLOT_IO: usize = 16 * 1024 * 1024;

fn target(cur: &sched::Task, attrs: u64) -> Option<MailslotTarget> {
    let (root, name) = crate::nt_pipe::open_name(cur, attrs)?;
    policy::classify(root.as_deref(), &name, |path| sched::nt_object::resolve_symbolic_links(path).ok())
}

fn put_handle(cur: &sched::Task, output: u64, object: Arc<NtObject>, access: u32, flags: u32) -> u32 {
    let table = cur.thread_group.nt_handles();
    let Some(handle) = table.insert(object, access) else { return STATUS_INVALID_PARAMETER; };
    let _ = table.set_flags(handle, flags);
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() { let _ = table.close(handle); return STATUS_ACCESS_VIOLATION; }
    STATUS_SUCCESS
}

/// `NtCreateMailslotFile(handle, access, attributes, io, options, quota,
/// max_message_size, read_timeout)`. The status block is not written.
/// # C: O(N_namespace)
pub(crate) fn create(call: NtCall) -> u64 {
    let Some(cur) = sched::live::current() else { return u64::from(STATUS_INVALID_PARAMETER); };
    if !cur.is_nt_personality() { return u64::from(STATUS_INVALID_PARAMETER); }
    let (Some(max_message_size), Some(timeout_ptr)) = (crate::nt_dispatch::stack_argument(6), crate::nt_dispatch::stack_argument(7)) else {
        return u64::from(STATUS_INVALID_PARAMETER);
    };
    let (handle_out, access, attributes, options) = (call.args.a0, call.args.a1 as u32, call.args.a2, call.args.a4 as u32);
    if let Err(status) = crate::nt_named_object::clear_handle(handle_out) { return status; }
    if attributes == 0 { return u64::from(STATUS_INVALID_PARAMETER); }
    match crate::nt_named_object::read_attributes(attributes) {
        Ok(attrs) => if let Err(status) = crate::nt_named_create::admit_attributes(attrs, false) { return status; },
        Err(status) => return status,
    }
    let given = if timeout_ptr == 0 { None } else {
        match uaccess::get_user_u64(timeout_ptr) { Ok(value) => Some(value as i64), Err(_) => return u64::from(STATUS_ACCESS_VIOLATION) }
    };
    let sd = match crate::nt_named_object::read_attributes(attributes).and_then(crate::nt_named_object::creation_descriptor) {
        Ok(sd) => sd, Err(status) => return status,
    };
    let slot = NtMailslot::new(max_message_size as u32, policy::read_timeout(given));
    // A mailslot with no name still needs a root directory; it is published
    // under no name.
    let created = match crate::nt_pipe::nameless_root(attributes) {
        Some(0) => return u64::from(STATUS_OBJECT_PATH_SYNTAX_BAD),
        Some(root) => match cur.thread_group.nt_handles().get_checked(NtHandle::from_raw(root as u32), Some(NtObjectType::Directory), 0) {
            Err(error) => return u64::from(error.status()),
            Ok(_) if access == 0 => return u64::from(STATUS_ACCESS_DENIED),
            Ok(_) => Ok(sched::nt_object::create_unnamed_mailslot(slot, options)),
        },
        None if access == 0 => return u64::from(STATUS_ACCESS_DENIED),
        None => policy::create_path(target(cur, attributes)).and_then(|path| sched::nt_object::create_mailslot(&path, slot, options)),
    };
    let object = match created { Ok(object) => object, Err(status) => return u64::from(status) };
    if let (Some(sd), Some(cell)) = (sd.as_ref(), object.security()) {
        cell.store(sd, crate::nt_named_create::ALL_PARTS, Some(&sched::nt_object::process_token(cur).subject()));
    }
    let flags = uaccess::get_user_u32(attributes + crate::nt_object_name::ATTRIBUTES_ATTRIBUTES).unwrap_or(0);
    u64::from(put_handle(cur, handle_out, object, policy::reader_access(access), crate::nt_named_create::handle_flags(flags)))
}

/// A file open naming the mailslot device or one mailslot: open a writer,
/// or the device itself. `None` for names off the device.
/// # C: O(N_namespace)
pub(crate) fn open(cur: &sched::Task, output: u64, desired: u32, attrs: u64, options: u32, sharing: u32, rejects_existing: bool) -> Option<u64> {
    let status = match target(cur, attrs)? {
        MailslotTarget::Device => {
            let device = cur.thread_group.nt_handles().new_fs_device_file(NtFsDevice::Mailslot, options);
            put_handle(cur, output, device, crate::nt_file_policy::granted_access(desired), 0)
        }
        MailslotTarget::Slot(path) => match sched::nt_object::lookup_mailslot(&path) {
            Err(status) => status,
            Ok(None) => STATUS_OBJECT_NAME_NOT_FOUND,
            Ok(Some(_)) if rejects_existing => STATUS_OBJECT_NAME_COLLISION,
            Ok(Some(named)) => match NtMailslotWriter::open(&named, desired, crate::nt_file_policy::granted_access(desired), sharing) {
                Ok(writer) => put_handle(cur, output, cur.thread_group.nt_handles().new_mailslot_writer(writer), policy::writer_access(desired), 0),
                Err(status) => status,
            },
        },
    };
    Some(u64::from(status))
}

/// `NtReadFile` on the mailslot, `NtWriteFile` on a writer; the other
/// pairing is `STATUS_INVALID_PARAMETER`. A synchronous read waits up to the
/// mailslot's read timeout. # Sleeps: yes (synchronous reads)
pub(crate) fn io(cur: &sched::Task, object: &Arc<NtObject>, end: &NtMailslotEnd, report: IoReport, length: usize, write: bool) -> u64 {
    if length > MAX_MAILSLOT_IO { return u64::from(STATUS_INVALID_PARAMETER); }
    match (end, write) {
        (NtMailslotEnd::Writer(writer), true) => {
            let Some(data) = user_bytes(report.buffer, length) else { return u64::from(STATUS_ACCESS_VIOLATION); };
            issue(cur, object, end, IoReport { buffer: 0, ..report }, Deadline::NONE, |_| Issued::Done(writer.write(data)))
        }
        (NtMailslotEnd::Reader(reader), false) => {
            let at_ns = policy::read_deadline(reader.slot().read_timeout(), crate::nt_timer::timer_deadline);
            issue(cur, object, end, report, Deadline { at_ns, status: STATUS_IO_TIMEOUT }, |op| reader.read(length, op))
        }
        _ => u64::from(STATUS_INVALID_PARAMETER),
    }
}

/// `FileMailslotQueryInformation`, and `STATUS_NOT_IMPLEMENTED` for every
/// other class a mailslot end is asked. # C: O(1)
pub(crate) fn query_information(end: &NtMailslotEnd, class: u32, information: u64, length: u32, io_status: u64) -> u64 {
    if class != FILE_MAILSLOT_QUERY_INFORMATION { return u64::from(STATUS_NOT_IMPLEMENTED); }
    if let Err(status) = policy::admit_query(end.reader().is_some(), length) { return u64::from(status); }
    let record = end.slot().query();
    if uaccess::copy_to_user(information, &record).is_err() { return u64::from(STATUS_ACCESS_VIOLATION); }
    crate::nt_file::write_io_status(io_status, u64::from(STATUS_SUCCESS), record.len() as u64);
    u64::from(STATUS_SUCCESS)
}

/// The common file-name query first admits the fixed record header on a
/// mailslot end; the full name is not exposed by this object owner. # C: O(1)
pub(crate) fn query_file_name_information(information: u64, length: u32, io_status: u64) -> u64 {
    if length < 8 {
        crate::nt_file::write_io_status(io_status, u64::from(STATUS_INFO_LENGTH_MISMATCH), 0);
        return u64::from(STATUS_INFO_LENGTH_MISMATCH);
    }
    if information == 0 {
        crate::nt_file::write_io_status(io_status, u64::from(STATUS_ACCESS_VIOLATION), 0);
        return u64::from(STATUS_ACCESS_VIOLATION);
    }
    crate::nt_file::write_io_status(io_status, u64::from(STATUS_INVALID_PARAMETER), 0);
    u64::from(STATUS_INVALID_PARAMETER)
}

/// `FileMailslotSetInformation`: the read timeout of the mailslot `handle`
/// names; no right is needed, a writer is the wrong type. # C: O(1)
pub(crate) fn set_information(cur: &sched::Task, handle: u32, information: u64, io_status: u64) -> u64 {
    let object = match cur.thread_group.nt_handles().get_checked(NtHandle::from_raw(handle), None, 0) {
        Ok(object) => object, Err(error) => return u64::from(error.status()),
    };
    let Some(slot) = object.mailslot_end().filter(|end| end.reader().is_some()).map(|end| Arc::clone(end.slot())) else {
        return u64::from(STATUS_OBJECT_TYPE_MISMATCH);
    };
    let Ok(timeout) = uaccess::get_user_u64(information) else { return u64::from(STATUS_ACCESS_VIOLATION); };
    slot.set_read_timeout(timeout as i64);
    crate::nt_file::write_io_status(io_status, u64::from(STATUS_SUCCESS), 0);
    u64::from(STATUS_SUCCESS)
}

/// `NtCancelIoFile` (`ex == false`) or `NtCancelIoFileEx` over reads. # C: O(reads)
pub(crate) fn cancel(cur: &sched::Task, end: &NtMailslotEnd, ex: bool, io: Option<u64>) -> bool {
    let pid = cur.thread_group.leader_pid().tid;
    end.cancel(if ex { sched::nt_object::IoCancel::Process { pid, io_status: io } } else { sched::nt_object::IoCancel::Thread { pid, tid: cur.tid } })
}
