//! `NtReadFile`/`NtWriteFile` transfer on a regular file under the
//! `nt_file_rw_policy` rules.

#![cfg(target_os = "oxide-kernel")]

extern crate alloc;
use alloc::{sync::Arc, vec};
use crate::nt_file_rw_policy::{self as policy, Start};

const EVENT_MODIFY_STATE: u32 = 0x0002;
const PAGE_SIZE: u64 = 4096;

/// Whether `len` bytes at `buffer` can be written: each page's first byte
/// is read and written back. # C: O(pages)
pub(crate) fn writable(buffer: u64, len: u32) -> bool {
    if len == 0 { return true; }
    let Some(end) = buffer.checked_add(u64::from(len)) else { return false; };
    let mut at = buffer;
    while at < end {
        let mut byte = [0u8; 1];
        if uaccess::copy_from_user(&mut byte, at).is_err() || uaccess::copy_to_user(at, &byte).is_err() { return false; }
        at = (at & !(PAGE_SIZE - 1)) + PAGE_SIZE;
    }
    let last = end - 1;
    let mut byte = [0u8; 1];
    uaccess::copy_from_user(&mut byte, last).is_ok() && uaccess::copy_to_user(last, &byte).is_ok()
}

fn caller_event(cur: &sched::Task, event: u64) -> Option<Arc<sched::nt_object::NtEvent>> {
    if event == 0 || event > u32::MAX as u64 { return None; }
    cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(event as u32), EVENT_MODIFY_STATE).and_then(|object| object.event())
}

/// Transfer `length` bytes between `report.buffer` and `file` from
/// `offset` (`None`: no offset pointer); `append`: the handle holds append
/// access only. Returns the service status. # C: O(length)
pub(crate) fn transfer(cur: &sched::Task, object: &Arc<sched::nt_object::NtObject>, file: &vfs::File,
                       report: crate::nt_io_report::IoReport, length: u32, offset: Option<i64>, write: bool, append: bool) -> u64 {
    if length != 0 {
        let valid = if write {
            // NtWriteFile reads the caller's buffer; supervisor-mode usercopy
            // alone cannot reject a Windows PAGE_NOACCESS VMA.
            crate::userbuf::validate_user_buf_readable(report.buffer, u64::from(length), 1).is_ok()
        } else {
            // NtReadFile writes the caller's buffer and must reject a
            // read-only or inaccessible VMA before touching the file.
            crate::userbuf::validate_user_buf_writable(report.buffer, u64::from(length), 1).is_ok()
        };
        // The failed transfer leaves the caller's IO_STATUS_BLOCK untouched,
        // but the request has still armed its completion event. Keep the
        // event transition separate from `finish`: that path would report
        // the status block, while native only resets the event here.
        if !valid {
            if let Some(event) = caller_event(cur, report.event) { event.reset(); }
            return policy::STATUS_INVALID_USER_BUFFER;
        }
    }
    let options = object.file_info().map_or(0, |info| info.options);
    let (status, total) = match policy::start(options, write, append, offset) {
        Err(status) => (status, 0),
        Ok(start) => run(file, report.buffer, length, start, write, !policy::asynchronous(options)),
    };
    finish(cur, object, report, options, write, status, total)
}

fn run(file: &vfs::File, buffer: u64, length: u32, start: Start, write: bool, sync: bool) -> (u64, u64) {
    let mut data = vec![0u8; length as usize];
    if write && uaccess::copy_from_user(&mut data, buffer).is_err() { return (policy::STATUS_INVALID_USER_BUFFER, 0); }
    let at = match start {
        Start::Pointer => None,
        Start::At(at) => Some(at),
        Start::End => Some(vfs::generic_fillattr(file.inode(), &vfs::IDENTITY).size),
    };
    let result = match (write, at) {
        (true, None) => file.write(&data),
        (true, Some(at)) => file.pwrite(&data, at as i64),
        (false, None) => file.read(&mut data),
        (false, Some(at)) => file.pread(&mut data, at as i64),
    };
    let total = match result { Ok(n) => n as u64, Err(error) => return (crate::nt_file_policy::status_from_errno(-(error as i64)), 0) };
    if let (true, Some(at)) = (sync, at) { file.set_pos(at + total); }
    if !write && total != 0 && uaccess::copy_to_user(buffer, &data[..total as usize]).is_err() { return (crate::nt_file_status::STATUS_ACCESS_VIOLATION, 0); }
    (policy::transfer_status(write, total, length), total)
}

fn finish(cur: &sched::Task, object: &Arc<sched::nt_object::NtObject>, report: crate::nt_io_report::IoReport,
          options: u32, write: bool, status: u64, total: u64) -> u64 {
    let outcome = policy::outcome(options, write, status, report.apc != 0, report.apc_context);
    let event = caller_event(cur, report.event);
    if outcome.reports {
        crate::nt_file::write_io_status(report.io_status, status, total);
        if let Some(event) = &event { event.set(); }
        if outcome.queue_apc {
            if let Some(task) = sched::registry::lookup(cur.tid) {
                let apc = sched::nt_apc::Apc { routine: report.apc, argument1: report.apc_context, argument2: report.io_status, argument3: 0, flags: 0 };
                let _ = sched::nt_apc::ApcThread::new(task).queue(apc);
            }
        }
    } else if outcome.ret != policy::STATUS_PENDING {
        if let Some(event) = &event { event.reset(); }
    }
    if outcome.post_port {
        let skip = object.completion_modes() & sched::nt_object::FILE_SKIP_COMPLETION_PORT_ON_SUCCESS != 0;
        if let Some((port, key)) = object.file_completion().filter(|_| outcome.ret == policy::STATUS_PENDING || !skip) {
            port.post(sched::nt_object::NtCompletionPacket { key, overlapped: report.apc_context, status: status as u32, information: total });
        }
    }
    outcome.ret
}
