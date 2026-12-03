//! Caller side of driver-owned devices (`31gi§5`): opens, reads, writes,
//! control requests, flushes, volume queries and cancels on a device file
//! become IRPs for the managing driver host. Queue, answer and finish
//! state are `sched::nt_object::driver`'s; report order is `nt_io_report`'s.

#![cfg(target_os = "oxide-kernel")]

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use sched::nt_object::driver::uapi::{IrpCall, FILE_SYNCHRONOUS_IO, METHOD_MASK, STATUS_CANCELLED, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_PENDING, STATUS_SUCCESS};
use sched::nt_object::driver::{IrpResult, NtDeviceManager, NtIrp};
use sched::nt_object::{IoCancel, IoOwner, NtObject};
use sync::{Spinlock, TaskList as HandoffLock};
use crate::nt_io_report::{Delivery, IoReport};

const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
/// Largest transfer one IRP carries, as for file I/O.
const MAX_IRP_BYTES: usize = 16 * 1024 * 1024;

/// Open of driver-owned `device`: a device file and its queued CREATE.
/// # C: O(1)
pub(crate) fn open(cur: &sched::Task, output: u64, desired: u32, sharing: u32, options: u32, device: &Arc<NtObject>) -> u64 {
    let access = crate::nt_file_policy::granted_access(desired);
    let file = NtDeviceManager::open(device, access, sharing, options, Some(NtDeviceManager::requester(cur)));
    let table = cur.thread_group.nt_handles();
    let Some(handle) = table.insert(file, access) else { return u64::from(STATUS_NO_MEMORY); };
    if uaccess::put_user_u64(output, u64::from(handle.raw())).is_err() {
        let _ = crate::nt_dispatch::close_native_handle(&table, handle.raw());
        return u64::from(STATUS_INVALID_PARAMETER);
    }
    u64::from(STATUS_SUCCESS)
}

/// Submit one IRP for `file` and report it: a synchronous handle waits
/// for the finish; an overlapped one waits for the host's answer and
/// returns `STATUS_PENDING` when the driver holds it. # Sleeps: yes
/// # C: O(input + output)
fn issue(cur: &sched::Task, file: &Arc<NtObject>, call: IrpCall, input: Vec<u8>, out_size: u32, report: IoReport) -> u64 {
    let Some(open) = file.device_file() else { return u64::from(STATUS_INVALID_PARAMETER); };
    let synchronous = open.options() & FILE_SYNCHRONOUS_IO != 0;
    let Some(delivery) = Delivery::new(cur, file, report) else { return u64::from(STATUS_INVALID_PARAMETER); };
    let owner = IoOwner { pid: cur.thread_group.leader_pid().tid, tid: cur.tid, io_status: report.io_status };
    let handoff: Arc<Spinlock<Option<Delivery>, HandoffLock>> = Arc::new(Spinlock::new(None));
    let later = Arc::clone(&handoff);
    let completion = Box::new(move |result: IrpResult| {
        let delivery = later.lock().take();
        if let Some(delivery) = delivery { delivery.deliver(result.status, result.information, &result.data); }
    });
    let irp = match NtDeviceManager::submit(file, call, input, out_size, Some(NtDeviceManager::requester(cur)), owner, completion) {
        Ok(irp) => irp,
        Err(status) => return u64::from(status),
    };
    delivery.arm();
    let ready = |irp: &NtIrp| irp.is_finished() || (!synchronous && irp.is_pending());
    // SAFETY: NT service work runs in process context holding no driver
    // lock; the IRP Arc outlives the wait.
    if !unsafe { irp.wait(timekeeper::monotonic_ns, ready) } {
        NtDeviceManager::cancel_irp(&irp);
        delivery.deliver(STATUS_CANCELLED, 0, &[]);
        return u64::from(STATUS_CANCELLED);
    }
    if let Some(result) = irp.result() {
        delivery.deliver(result.status, result.information, &result.data);
        return u64::from(result.status);
    }
    *handoff.lock() = Some(delivery);
    // A finish between the wait and the handoff ran with no record to
    // deliver; whichever side takes the record reports, exactly once.
    if let Some(result) = irp.result() {
        let delivery = handoff.lock().take();
        if let Some(delivery) = delivery { delivery.deliver(result.status, result.information, &result.data); }
    }
    u64::from(STATUS_PENDING)
}

fn user_bytes(address: u64, length: usize) -> Option<Vec<u8>> {
    let mut bytes = alloc::vec![0u8; length];
    if length != 0 && uaccess::copy_from_user(&mut bytes, address).is_err() { return None; }
    Some(bytes)
}

/// `NtReadFile`/`NtWriteFile` on device file `file`. # Sleeps: yes # C: O(length)
pub(crate) fn io(cur: &sched::Task, file: &Arc<NtObject>, report: IoReport, length: u32, offset: Option<u64>, write: bool) -> u64 {
    if length as usize > MAX_IRP_BYTES { return u64::from(STATUS_INVALID_PARAMETER); }
    let pos = offset.unwrap_or(0);
    if write {
        let Some(data) = user_bytes(report.buffer, length as usize) else { return STATUS_ACCESS_VIOLATION; };
        return issue(cur, file, IrpCall::Write { key: 0, pos }, data, 0, IoReport { buffer: 0, ..report });
    }
    issue(cur, file, IrpCall::Read { key: 0, pos }, Vec::new(), length, report)
}

/// `NtDeviceIoControlFile`/`NtFsControlFile` on device file `file`: the
/// input, followed by the output buffer's contents for a non-buffered
/// method. # Sleeps: yes # C: O(input + output)
pub(crate) fn control(cur: &sched::Task, file: &Arc<NtObject>, code: u32, input: u64, input_length: usize,
                      output: u64, output_length: usize, report: IoReport) -> u64 {
    if input_length > MAX_IRP_BYTES || output_length > MAX_IRP_BYTES { return u64::from(STATUS_INVALID_PARAMETER); }
    let Some(mut data) = user_bytes(input, input_length) else { return STATUS_ACCESS_VIOLATION; };
    if code & METHOD_MASK != 0 {
        let Some(tail) = user_bytes(output, output_length) else { return STATUS_ACCESS_VIOLATION; };
        data.extend_from_slice(&tail);
    }
    issue(cur, file, IrpCall::Ioctl { code }, data, output_length as u32, IoReport { buffer: output, ..report })
}

/// `NtFlushBuffersFile` on device file `file`. # Sleeps: yes # C: O(1)
pub(crate) fn flush(cur: &sched::Task, file: &Arc<NtObject>, io_status: u64) -> u64 {
    issue(cur, file, IrpCall::Flush, Vec::new(), 0, IoReport { event: 0, apc: 0, apc_context: 0, io_status, buffer: 0 })
}

/// `NtQueryVolumeInformationFile` on device file `file`. # Sleeps: yes # C: O(length)
pub(crate) fn volume(cur: &sched::Task, file: &Arc<NtObject>, io_status: u64, information: u64, length: u32, class: u32) -> u64 {
    if length as usize > MAX_IRP_BYTES { return u64::from(STATUS_INVALID_PARAMETER); }
    issue(cur, file, IrpCall::Volume { info_class: class }, Vec::new(), length,
        IoReport { event: 0, apc: 0, apc_context: 0, io_status, buffer: information })
}

/// `NtCancelIoFile(Ex)` on device file `file`: whether any IRP matched.
/// # C: O(N_inflight)
pub(crate) fn cancel(cur: &sched::Task, file: &Arc<NtObject>, ex: bool, io: Option<u64>) -> bool {
    let pid = cur.thread_group.leader_pid().tid;
    NtDeviceManager::cancel(file, if ex { IoCancel::Process { pid, io_status: io } } else { IoCancel::Thread { pid, tid: cur.tid } })
}
