//! Issue one pipe or mailslot operation and deliver its result to the
//! issuing process.
//!
//! Every operation reports through `nt_io_report` when it retires. An
//! overlapped handle returns `STATUS_PENDING`; a synchronous one parks the
//! issuing thread until the operation retires, until its deadline passes,
//! or, on an alert handle, until a user APC is queued.

#![cfg(target_os = "oxide-kernel")]

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use sched::nt_object::{IoOwner, NtIoIssuer, NtPipeIssued as Issued, NtPipeRetirement, PipeOp, PipeResult};
use crate::nt_io_report::{Delivery, IoReport};
use sync::{Spinlock, TaskList as PipeSlotLock};

use sched::nt_object::pipe_uapi::{STATUS_CANCELLED, STATUS_PENDING};
const STATUS_USER_APC: u32 = 0x0000_00c0;


/// A synchronous wait's deadline (monotonic ns, 0 none) and the status an
/// operation still held at it fails with.
#[derive(Copy, Clone)]
pub(crate) struct Deadline { pub at_ns: u64, pub status: u32 }

impl Deadline { pub(crate) const NONE: Self = Self { at_ns: 0, status: STATUS_CANCELLED }; }

/// Issue one operation through `endpoint` and report it. Returns the status
/// the service returns. A synchronous operation still held at `deadline` is
/// withdrawn and fails with its status without reporting through the status
/// block. # Sleeps: yes (synchronous handles)
pub(crate) fn issue<T: NtIoIssuer>(cur: &sched::Task, object: &Arc<sched::nt_object::NtObject>, endpoint: &T,
                    report: IoReport, deadline: Deadline, start: impl FnOnce(PipeOp) -> Issued) -> u64 {
    let Some(delivery) = Delivery::new(cur, object, report) else { return u64::from(sched::nt_object::pipe_uapi::STATUS_INVALID_PARAMETER); };
    let owner = IoOwner { blocking: endpoint.synchronous(), ..IoOwner::issued(cur, object, report.io_status, report.apc_context, report.event) };
    delivery.arm();
    let pending: Arc<Spinlock<Option<Delivery>, PipeSlotLock>> = Arc::new(Spinlock::new(None));
    let retired: Arc<Spinlock<Option<u32>, PipeSlotLock>> = Arc::new(Spinlock::new(None));
    let (later, finished) = (Arc::clone(&pending), Arc::clone(&retired));
    let op = PipeOp::new(owner, Box::new(move |result| {
        // The issuer is marked retired before the operation's own APC is
        // queued, so that APC cannot end a synchronous alertable wait early.
        let delivery = later.lock().take();
        let status = result.status;
        match delivery {
            Some(delivery) => delivery.deliver_with(status, result.information as u64, &result.data, || *finished.lock() = Some(status)),
            None => *finished.lock() = Some(status),
        }
    }));
    let id = op.id();
    // The completion owns the delivery record only once the operation is
    // known to be held; an immediate result is delivered here instead.
    let report_now = |delivery: Delivery, result: PipeResult| { let status = result.status; delivery.deliver_immediate(result.status, result.information as u64, &result.data); u64::from(status) };
    *pending.lock() = Some(delivery);
    match start(op) {
        Issued::Failed(status) => { pending.lock().take(); u64::from(status) }
        Issued::Pending if !endpoint.synchronous() => u64::from(STATUS_PENDING),
        // A synchronous issuer waits for its operation, alertably on an
        // alert handle; an APC leaves the operation pending.
        Issued::Pending => {
            // SAFETY: native NT service in process context; no pipe lock is held here.
            match unsafe { endpoint.wait_retired(|| retired.lock().is_some(), endpoint.alertable().then_some(&cur.nt_apc_queue), deadline.at_ns) } {
                NtPipeRetirement::Retired => u64::from(retired.lock().unwrap_or(STATUS_CANCELLED)),
                NtPipeRetirement::TimedOut => {
                    // Withdrawn while its report is still ours to drop; one
                    // that retired meanwhile has already reported.
                    let held = pending.lock().take();
                    match held {
                        Some(delivery) => { endpoint.cancel_op(id); delivery.release_waiters(); u64::from(deadline.status) }
                        None => u64::from(retired.lock().unwrap_or(deadline.status)),
                    }
                }
                NtPipeRetirement::Alerted => crate::nt_alert::STATUS_ALERTED,
                NtPipeRetirement::UserApc => { cur.nt_apc_queue.request_delivery(); u64::from(STATUS_USER_APC) }
                NtPipeRetirement::Killed => { endpoint.cancel_op(id); u64::from(retired.lock().unwrap_or(STATUS_CANCELLED)) }
            }
        }
        Issued::Done(result) => match pending.lock().take() { Some(delivery) => report_now(delivery, result), None => u64::from(result.status) },
    }
}

/// An issuer whose operations the caller always waits for, non-alertably,
/// whatever its handle's mode (`NtFlushBuffersFile`).
pub(crate) struct Blocking<'a, T>(pub &'a T);

impl<T: NtIoIssuer> NtIoIssuer for Blocking<'_, T> {
    fn synchronous(&self) -> bool { true }
    fn alertable(&self) -> bool { false }
    fn cancel_op(&self, id: u64) -> bool { self.0.cancel_op(id) }
    unsafe fn wait_retired(&self, done: impl FnMut() -> bool, _: Option<&sched::nt_apc::Queue>, deadline_ns: u64) -> NtPipeRetirement {
        // SAFETY: forwarded contract, without user APC delivery.
        unsafe { self.0.wait_retired(done, None, deadline_ns) }
    }
}

/// Copy a write buffer in from the caller. # C: O(len)
pub(crate) fn user_bytes(address: u64, length: usize) -> Option<Vec<u8>> {
    let mut bytes = alloc::vec![0u8; length];
    if length != 0 && uaccess::copy_from_user(&mut bytes, address).is_err() { return None; }
    Some(bytes)
}
