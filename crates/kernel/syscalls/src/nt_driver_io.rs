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

/// Open of driver-owned `device`: a device file and its queued CREATE.
/// # C: O(1)
pub(crate) fn open(cur: &sched::Task, output: u64, desired: u32, sharing: u32, options: u32, device: &Arc<NtObject>) -> u64 {
    // The driver's CREATE carries the access as asked; the handle carries it mapped.
    let access = crate::nt_file_policy::granted_access(desired);
    let file = NtDeviceManager::open(device, desired, sharing, options, NtDeviceManager::requester(cur));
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
    let irp = match NtDeviceManager::submit(file, call, input, out_size, NtDeviceManager::requester(cur), owner, completion) {
        Ok(irp) => irp,
        Err(status) => return u64::from(status),
    };
    delivery.arm();
    let ready = |irp: &NtIrp| irp.is_finished() || (!synchronous && irp.is_pending());
    // Only the thread terminating ends this wait early; its request is then
    // cancelled, as a terminating thread's requests are.
    // SAFETY: NT service work runs in process context holding no driver
    // lock; the IRP Arc outlives the wait.
    if !unsafe { irp.wait_killable(ready) } {
        NtDeviceManager::cancel_irp(&irp);
        delivery.deliver(STATUS_CANCELLED, 0, &[]);
        return u64::from(STATUS_CANCELLED);
    }
    // An overlapped IRP the driver marked pending returns pending, and its
    // completion is reported as any later one is, even if the driver had
    // already finished it by the time this thread woke.
    if !irp.reports_pending(synchronous) {
        if let Some(result) = irp.result() {
            delivery.deliver_immediate(result.status, result.information, &result.data);
            return u64::from(result.status);
        }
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

/// The caller's `length` bytes at `address`: any size the allocator grants
/// (`STATUS_NO_MEMORY` past that), `STATUS_ACCESS_VIOLATION` on a fault.
fn user_bytes(address: u64, length: usize) -> Result<Vec<u8>, u64> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).map_err(|_| u64::from(STATUS_NO_MEMORY))?;
    bytes.resize(length, 0);
    if length != 0 && uaccess::copy_from_user(&mut bytes, address).is_err() { return Err(STATUS_ACCESS_VIOLATION); }
    Ok(bytes)
}

/// `NtReadFile`/`NtWriteFile` on device file `file`. # Sleeps: yes # C: O(length)
pub(crate) fn io(cur: &sched::Task, file: &Arc<NtObject>, report: IoReport, length: u32, offset: Option<u64>, write: bool) -> u64 {
    let pos = offset.unwrap_or(0);
    if write {
        let data = match user_bytes(report.buffer, length as usize) { Ok(data) => data, Err(status) => return status };
        return issue(cur, file, IrpCall::Write { key: 0, pos }, data, 0, IoReport { buffer: 0, ..report });
    }
    issue(cur, file, IrpCall::Read { key: 0, pos }, Vec::new(), length, report)
}

/// `NtDeviceIoControlFile`/`NtFsControlFile` on device file `file`: the
/// input, followed by the output buffer's contents for a non-buffered
/// method. # Sleeps: yes # C: O(input + output)
pub(crate) fn control(cur: &sched::Task, file: &Arc<NtObject>, code: u32, input: u64, input_length: usize,
                      output: u64, output_length: usize, report: IoReport) -> u64 {
    let Ok(output_size) = u32::try_from(output_length) else { return u64::from(STATUS_INVALID_PARAMETER); };
    let mut data = match user_bytes(input, input_length) { Ok(data) => data, Err(status) => return status };
    if code & METHOD_MASK != 0 {
        let tail = match user_bytes(output, output_length) { Ok(tail) => tail, Err(status) => return status };
        if data.try_reserve(tail.len()).is_err() { return u64::from(STATUS_NO_MEMORY); }
        data.extend_from_slice(&tail);
    }
    issue(cur, file, IrpCall::Ioctl { code }, data, output_size, IoReport { buffer: output, ..report })
}

/// `NtFlushBuffersFile` on device file `file`. # Sleeps: yes # C: O(1)
pub(crate) fn flush(cur: &sched::Task, file: &Arc<NtObject>, io_status: u64) -> u64 {
    issue(cur, file, IrpCall::Flush, Vec::new(), 0, IoReport { event: 0, apc: 0, apc_context: 0, io_status, buffer: 0 })
}

/// `NtQueryVolumeInformationFile` on device file `file`. # Sleeps: yes # C: O(length)
pub(crate) fn volume(cur: &sched::Task, file: &Arc<NtObject>, io_status: u64, information: u64, length: u32, class: u32) -> u64 {
    issue(cur, file, IrpCall::Volume { info_class: class }, Vec::new(), length,
        IoReport { event: 0, apc: 0, apc_context: 0, io_status, buffer: information })
}

/// `NtCancelIoFile(Ex)` on device file `file`: whether any IRP matched.
/// The thread form returns only once the driver has finished every IRP it
/// cancelled, so the caller may free their buffers; the wait is alertable.
/// # Sleeps: yes # C: O(N_inflight)
pub(crate) fn cancel(cur: &sched::Task, file: &Arc<NtObject>, ex: bool, io: Option<u64>) -> bool {
    let pid = cur.thread_group.leader_pid().tid;
    let cancelled = NtDeviceManager::cancel(file, if ex { IoCancel::Process { pid, io_status: io } } else { IoCancel::Thread { pid, tid: cur.tid } });
    if !ex {
        for irp in &cancelled {
            // SAFETY: NT service work runs in process context holding no
            // driver lock; the IRP Arc outlives the wait.
            if !unsafe { irp.wait_killable(|irp| irp.is_finished()) } { break; }
        }
    }
    !cancelled.is_empty()
}
