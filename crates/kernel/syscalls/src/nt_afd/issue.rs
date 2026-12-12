//! Issue one socket operation and report it. A result known before the
//! service returns is reported at once, except an error, which only the
//! service status carries (unless the request was already marked pending).
//! An operation that must wait is held on one of the socket's queues; one
//! that retired before the service returns reports its final status, else
//! an overlapped handle returns `STATUS_PENDING` and a synchronous one
//! blocks until it retires (`socket::handoff`).

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use sched::nt_object::socket::uapi::STATUS_INVALID_PARAMETER;
use sched::nt_object::socket::{NtSocket, Queue, SockAsync, SockOp};
use sched::nt_object::{IoOwner, NtObject, NtPipeRetirement};
use sync::{Spinlock, TaskList as SlotLock};
use crate::nt_io_report::{Delivery, IoReport};

const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x10;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const STATUS_USER_APC: u32 = 0x0000_00c0;

/// Whether `status` is an error (severity 3). # C: O(1)
pub(super) const fn is_error(status: u32) -> bool { status >> 30 == 3 }

/// One control request on a socket handle.
pub(super) struct Call<'a> {
    pub cur: &'a sched::Task,
    pub object: Arc<NtObject>,
    pub socket: Arc<NtSocket>,
    pub code: u32,
    pub input: Vec<u8>,
    /// The caller's input pointer (`IOCTL_AFD_GET_EVENTS` passes a handle in it).
    pub in_ptr: u64,
    pub output: u64,
    pub out_len: usize,
    pub report: IoReport,
}

impl Call<'_> {
    /// The handle's open options. # C: O(1)
    fn options(&self) -> u32 { self.object.file_info().map_or(0, |info| info.options) }
    /// Whether the handle completes I/O before the service returns. # C: O(1)
    pub fn synchronous(&self) -> bool { self.options() & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) != 0 }

    /// Report a result known now: `data` goes to the output buffer and
    /// `info` to the status block. An error reports nothing unless
    /// `pending` marked the request as already accepted. # C: O(data)
    pub fn reply(&self, status: u32, info: u64, data: &[u8], pending: bool) -> u64 {
        if is_error(status) && !pending { return u64::from(status); }
        let report = IoReport { buffer: self.output, ..self.report };
        let Some(delivery) = Delivery::new(self.cur, &self.object, report) else { return u64::from(STATUS_INVALID_PARAMETER) };
        delivery.arm();
        delivery.deliver_immediate(status, info, &data[..data.len().min(self.out_len)]);
        u64::from(status)
    }

    /// The report a held operation retires through. # C: O(1)
    pub fn reporter(&self) -> Option<Reporter> {
        let report = IoReport { buffer: self.output, ..self.report };
        let delivery = Delivery::new(self.cur, &self.object, report)?;
        delivery.arm();
        Some(Reporter { delivery: Some(delivery), retired: Arc::new(Spinlock::new(None)), waker: Arc::downgrade(&self.socket) })
    }

    /// Hold `body` (built over its reporter) on `queue` until it retires;
    /// `deadline_ns` (0: none) ends it with `deadline_status`. # Sleeps: yes (synchronous handles)
    pub fn hold(&self, queue: Queue, deadline_ns: u64, deadline_status: u32,
                body: impl FnOnce(Reporter) -> Box<dyn SockAsync>) -> u64 {
        let Some(reporter) = self.reporter() else { return u64::from(STATUS_INVALID_PARAMETER) };
        let retired = Arc::clone(&reporter.retired);
        let mut owner = IoOwner::issued(self.cur, &self.object, self.report.io_status, self.report.apc_context, self.report.event);
        owner.blocking = self.synchronous();
        let op = SockOp::new(owner, deadline_ns, deadline_status, body(reporter));
        self.socket.queue(queue, Arc::clone(&op));
        if sched::nt_object::socket::handoff::attempted_in_request(queue) { super::pump::kick(&self.socket); }
        else { super::pump::defer(&self.socket); }
        self.wait(&self.socket, &op, &retired, Some(queue))
    }

    /// Hold an already built operation (one queued on several sockets). # Sleeps: yes (synchronous handles)
    pub fn wait_for(&self, on: &Arc<NtSocket>, op: &Arc<SockOp>, retired: &Arc<Spinlock<Option<u32>, SlotLock>>) -> u64 {
        super::pump::kick(on);
        self.wait(on, op, retired, None)
    }

    fn wait(&self, on: &Arc<NtSocket>, op: &Arc<SockOp>, retired: &Arc<Spinlock<Option<u32>, SlotLock>>, queue: Option<Queue>) -> u64 {
        use sched::nt_object::socket::handoff::{handoff, retired_at_handoff, Handoff};
        let seen = *retired.lock();
        let seen = match queue { Some(queue) => retired_at_handoff(queue, seen), None => seen };
        if let Handoff::Return(status) = handoff(seen, self.synchronous()) { return u64::from(status); }
        let alertable = self.options() & FILE_SYNCHRONOUS_IO_ALERT != 0;
        // SAFETY: native NT service in process context; no socket lock is held here.
        match unsafe { on.wait_retired(|| retired.lock().is_some(), alertable.then_some(&self.cur.nt_apc_queue), 0) } {
            NtPipeRetirement::Alerted => crate::nt_alert::STATUS_ALERTED,
            NtPipeRetirement::UserApc => { self.cur.nt_apc_queue.request_delivery(); u64::from(STATUS_USER_APC) }
            NtPipeRetirement::Killed => {
                on.cancel(sched::nt_object::IoCancel::Blocking { pid: op.owner.pid, tid: op.owner.tid, io_status: Some(op.owner.io_status) },
                    sched::nt_object::STATUS_CANCELLED);
                u64::from(retired.lock().unwrap_or(sched::nt_object::STATUS_CANCELLED))
            }
            _ => u64::from(retired.lock().unwrap_or(sched::nt_object::STATUS_CANCELLED)),
        }
    }
}

/// Where one held operation reports when it retires.
pub(super) struct Reporter {
    delivery: Option<Delivery>,
    pub retired: Arc<Spinlock<Option<u32>, SlotLock>>,
    /// The socket whose waiters a synchronous issuer blocks on.
    waker: alloc::sync::Weak<NtSocket>,
}

impl Reporter {
    /// Write `bytes` into the issuing process before the report. # C: O(bytes)
    pub fn write(&self, va: u64, bytes: &[u8]) { if let Some(delivery) = &self.delivery { delivery.write(va, bytes); } }

    /// Report `status`, `info` and output `data`; a synchronous issuer wakes. # C: O(data)
    pub fn done(mut self, status: u32, info: u64, data: &[u8]) {
        if let Some(delivery) = self.delivery.take() { delivery.deliver(status, info, data); }
        *self.retired.lock() = Some(status);
        if let Some(socket) = self.waker.upgrade() { socket.waiters.wake_all(); }
    }
}
