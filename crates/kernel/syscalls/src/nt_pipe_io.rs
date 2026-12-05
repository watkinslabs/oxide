//! Issue one pipe operation and deliver its result to the issuing process.
//!
//! A synchronous handle parks the issuing thread until the operation
//! retires and then delivers in its own context. An overlapped handle
//! returns `STATUS_PENDING`; the operation's completion later reports
//! through `nt_io_report`.

#![cfg(target_os = "oxide-kernel")]

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use sched::nt_object::{IoOwner, NtPipeEndpoint, NtPipeIssued as Issued, PipeOp, PipeResult};
use crate::nt_io_report::{Delivery, IoReport};
use sync::{Spinlock, TaskList as PipeSlotLock};

use sched::nt_object::pipe_uapi::{STATUS_CANCELLED, STATUS_PENDING};


/// Issue one operation through `endpoint` and report it. Returns the status
/// the service returns. # Sleeps: yes (synchronous handles)
pub(crate) fn issue(cur: &sched::Task, object: &sched::nt_object::NtObject, endpoint: &NtPipeEndpoint,
                    report: IoReport, start: impl FnOnce(PipeOp) -> Issued) -> u64 {
    let Some(delivery) = Delivery::new(cur, object, report) else { return u64::from(sched::nt_object::pipe_uapi::STATUS_INVALID_PARAMETER); };
    let owner = IoOwner { pid: cur.thread_group.leader_pid().tid, tid: cur.tid, io_status: report.io_status };
    delivery.arm();
    if endpoint.synchronous() {
        let slot: Arc<Spinlock<Option<PipeResult>, PipeSlotLock>> = Arc::new(Spinlock::new(None));
        let filled = Arc::clone(&slot);
        let op = PipeOp::new(owner, Box::new(move |result| { *filled.lock() = Some(result); }));
        let id = op.id();
        let result = match start(op) {
            Issued::Failed(status) => return u64::from(status),
            Issued::Done(result) => result,
            Issued::Pending => {
                // SAFETY: native NT service in process context; no pipe lock is held here.
                if !unsafe { endpoint.wait_retired(|| slot.lock().is_some()) } { endpoint.cancel_op(id); }
                slot.lock().take().unwrap_or(PipeResult::status(STATUS_CANCELLED))
            }
        };
        let status = result.status;
        delivery.deliver(result.status, result.information as u64, &result.data);
        return u64::from(status);
    }
    let pending: Arc<Spinlock<Option<Delivery>, PipeSlotLock>> = Arc::new(Spinlock::new(None));
    let later = Arc::clone(&pending);
    let op = PipeOp::new(owner, Box::new(move |result| {
        let delivery = later.lock().take();
        if let Some(delivery) = delivery { delivery.deliver(result.status, result.information as u64, &result.data); }
    }));
    // The completion owns the delivery record only once the operation is
    // known to be held; an immediate result is delivered here instead.
    let report_now = |delivery: Delivery, result: PipeResult| { let status = result.status; delivery.deliver_immediate(result.status, result.information as u64, &result.data); u64::from(status) };
    *pending.lock() = Some(delivery);
    match start(op) {
        Issued::Failed(status) => { pending.lock().take(); u64::from(status) }
        Issued::Pending => u64::from(STATUS_PENDING),
        Issued::Done(result) => match pending.lock().take() { Some(delivery) => report_now(delivery, result), None => u64::from(result.status) },
    }
}

/// Copy a write buffer in from the caller. # C: O(len)
pub(crate) fn user_bytes(address: u64, length: usize) -> Option<Vec<u8>> {
    let mut bytes = alloc::vec![0u8; length];
    if length != 0 && uaccess::copy_from_user(&mut bytes, address).is_err() { return None; }
    Some(bytes)
}
