//! Issue one pipe operation and deliver its result to the issuing process.
//!
//! A synchronous handle parks the issuing thread until the operation
//! retires and then delivers in its own context. An overlapped handle
//! returns `STATUS_PENDING`; the operation's completion later writes the
//! data and IO_STATUS_BLOCK into the issuing process's address space, then
//! queues the caller's APC, or posts the handle's completion port, and sets
//! the caller's event — in that order, so a waiter woken by the event reads
//! a final status block.

#![cfg(target_os = "oxide-kernel")]

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use sched::nt_object::{NtPipeEndpoint, NtPipeIssued as Issued, PipeOp, PipeOpOwner, PipeResult};
use sync::{Spinlock, TaskList as PipeSlotLock};

use sched::nt_object::pipe_uapi::{STATUS_CANCELLED, STATUS_PENDING};

const EVENT_MODIFY_STATE: u32 = 0x0002;

/// Where one operation reports: caller event, APC, APC context (completion
/// value), IO_STATUS_BLOCK and the read buffer.
#[derive(Copy, Clone, Debug)]
pub(crate) struct PipeReport { pub event: u64, pub apc: u64, pub apc_context: u64, pub io_status: u64, pub buffer: u64 }

struct Delivery {
    mm: Arc<vmm::AddressSpace>,
    event: Option<Arc<sched::nt_object::NtEvent>>,
    port: Option<(Arc<sched::nt_object::NtCompletionPort>, u64)>,
    tid: u32,
    report: PipeReport,
}

impl Delivery {
    fn new(cur: &sched::Task, object: &sched::nt_object::NtObject, report: PipeReport) -> Option<Self> {
        // SAFETY: the issuing task is current; its mm slot is stable while it runs this service.
        let mm = unsafe { cur.mm_ref() }?.clone();
        let event = if report.event == 0 || report.event > u32::MAX as u64 { None } else {
            cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(report.event as u32), EVENT_MODIFY_STATE)
                .and_then(|object| object.event())
        };
        Some(Self { mm, event, port: object.file_completion(), tid: cur.tid, report })
    }

    /// The caller's event is reset when the operation is created.
    fn arm(&self) { if let Some(event) = &self.event { event.reset(); } }

    fn deliver(self, result: &PipeResult) {
        let report = self.report;
        if !result.data.is_empty() && report.buffer != 0 { write_user(&self.mm, report.buffer, &result.data); }
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&u64::from(result.status).to_le_bytes());
        block[8..].copy_from_slice(&(result.information as u64).to_le_bytes());
        if report.io_status != 0 { write_user(&self.mm, report.io_status, &block); }
        if report.apc != 0 {
            if let Some(thread) = sched::registry::lookup(self.tid) {
                let apc = sched::nt_apc::Apc { routine: report.apc, argument1: report.apc_context, argument2: report.io_status, argument3: 0, flags: 0 };
                if thread.nt_apc_queue.push(apc).is_ok() { sched::live::wake_if_sleeping(&thread); }
            }
        } else if report.apc_context != 0 {
            if let Some((port, key)) = &self.port {
                port.post(sched::nt_object::NtCompletionPacket { key: *key, overlapped: report.apc_context,
                    status: result.status, information: result.information as u64 });
            }
        }
        if let Some(event) = &self.event { event.set(); }
    }
}

/// Copy `bytes` to `va` in `mm`: through the caller's own mapping when `mm`
/// is current, else through the target address space's page tables.
fn write_user(mm: &Arc<vmm::AddressSpace>, va: u64, bytes: &[u8]) {
    let local = sched::live::current().and_then(|cur| unsafe { cur.mm_ref() }.map(|own| Arc::ptr_eq(own, mm))).unwrap_or(false);
    if local { let _ = uaccess::copy_to_user(va, bytes); return; }
    crate::nt_process_memory::write_remote(mm, va, bytes);
}

/// Issue one operation through `endpoint` and report it. Returns the status
/// the service returns. # Sleeps: yes (synchronous handles)
pub(crate) fn issue(cur: &sched::Task, object: &sched::nt_object::NtObject, endpoint: &NtPipeEndpoint,
                    report: PipeReport, start: impl FnOnce(PipeOp) -> Issued) -> u64 {
    let Some(delivery) = Delivery::new(cur, object, report) else { return u64::from(sched::nt_object::pipe_uapi::STATUS_INVALID_PARAMETER); };
    let owner = PipeOpOwner { pid: cur.thread_group.leader_pid().tid, tid: cur.tid, io_status: report.io_status };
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
        delivery.deliver(&result);
        return u64::from(status);
    }
    let pending: Arc<Spinlock<Option<Delivery>, PipeSlotLock>> = Arc::new(Spinlock::new(None));
    let later = Arc::clone(&pending);
    let op = PipeOp::new(owner, Box::new(move |result| {
        let delivery = later.lock().take();
        if let Some(delivery) = delivery { delivery.deliver(&result); }
    }));
    // The completion owns the delivery record only once the operation is
    // known to be held; an immediate result is delivered here instead.
    let report_now = |delivery: Delivery, result: PipeResult| { let status = result.status; delivery.deliver(&result); u64::from(status) };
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
