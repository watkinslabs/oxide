//! Delivery of one finished NT I/O operation to the issuing process: the
//! single owner of the overlapped completion order shared by named pipes
//! and driver-host IRPs.
//!
//! The data and IO_STATUS_BLOCK are written into the issuing process's
//! address space, then the caller's APC is queued, or the handle's
//! completion port is posted, and finally the caller's event is set — in
//! that order, so a waiter woken by the event reads a final status block.

#![cfg(target_os = "oxide-kernel")]

use alloc::sync::Arc;

const EVENT_MODIFY_STATE: u32 = 0x0002;

/// Where one operation reports: caller event, APC, APC context (completion
/// value), IO_STATUS_BLOCK and the output buffer.
#[derive(Copy, Clone, Debug)]
pub(crate) struct IoReport { pub event: u64, pub apc: u64, pub apc_context: u64, pub io_status: u64, pub buffer: u64 }

/// One operation's report targets, captured in the issuing thread so the
/// completion can run in any context.
pub(crate) struct Delivery {
    mm: Arc<vmm::AddressSpace>,
    event: Option<Arc<sched::nt_object::NtEvent>>,
    port: Option<(Arc<sched::nt_object::NtCompletionPort>, u64)>,
    tid: u32,
    report: IoReport,
}

impl Delivery {
    /// Capture `report` for an operation `cur` issues on `object`. # C: O(1)
    pub(crate) fn new(cur: &sched::Task, object: &sched::nt_object::NtObject, report: IoReport) -> Option<Self> {
        // SAFETY: the issuing task is current; its mm slot is stable while it runs this service.
        let mm = unsafe { cur.mm_ref() }?.clone();
        let event = if report.event == 0 || report.event > u32::MAX as u64 { None } else {
            cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(report.event as u32), EVENT_MODIFY_STATE)
                .and_then(|object| object.event())
        };
        Some(Self { mm, event, port: object.file_completion(), tid: cur.tid, report })
    }

    /// The caller's event is reset when the operation is created. # C: O(1)
    pub(crate) fn arm(&self) { if let Some(event) = &self.event { event.reset(); } }

    /// Write `data`, the status block, then APC or port, then event. # C: O(data)
    pub(crate) fn deliver(self, status: u32, information: u64, data: &[u8]) {
        let report = self.report;
        if !data.is_empty() && report.buffer != 0 { write_user(&self.mm, report.buffer, data); }
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&u64::from(status).to_le_bytes());
        block[8..].copy_from_slice(&information.to_le_bytes());
        if report.io_status != 0 { write_user(&self.mm, report.io_status, &block); }
        if report.apc != 0 {
            if let Some(thread) = sched::registry::lookup(self.tid) {
                let apc = sched::nt_apc::Apc { routine: report.apc, argument1: report.apc_context, argument2: report.io_status, argument3: 0, flags: 0 };
                if thread.nt_apc_queue.push(apc).is_ok() { sched::live::wake_if_sleeping(&thread); }
            }
        } else if report.apc_context != 0 {
            if let Some((port, key)) = &self.port {
                port.post(sched::nt_object::NtCompletionPacket { key: *key, overlapped: report.apc_context, status, information });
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
