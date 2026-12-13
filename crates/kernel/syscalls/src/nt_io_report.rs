//! Delivery of one finished NT I/O operation to the issuing process: the
//! single owner of the overlapped completion order shared by named pipes
//! and driver-host IRPs.
//!
//! The data and IO_STATUS_BLOCK are written into the issuing process's
//! address space, then the caller's APC is queued, or the handle's
//! completion port is posted, and finally the caller's event is set — in
//! that order, so a waiter woken by the event reads a final status block.
//! With no caller event the object's own sync is set instead, so a wait on
//! the file handle itself ends with the operation.

#![cfg(target_os = "oxide-kernel")]

use alloc::sync::{Arc, Weak};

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
    /// The object's own sync: unsignaled while the operation is queued, set
    /// at completion when no caller event takes the signal, unless the
    /// object skips its signal at that moment.
    /// Weak: a held operation never keeps its object alive.
    fd_sync: Option<(Weak<sched::nt_object::NtObject>, Arc<sched::nt_object::NtEvent>)>,
    /// The file object may be bound to a completion port after an operation
    /// is queued; resolve that late binding when the operation retires.
    completion_object: Weak<sched::nt_object::NtObject>,
    port: Option<(Arc<sched::nt_object::NtCompletionPort>, u64)>,
    /// The object skips the port for an operation that never returned pending.
    skip_immediate: bool,
    thread: sched::nt_apc::ApcThread,
    report: IoReport,
}

impl Delivery {
    /// Capture `report` for an operation `cur` issues on `object`. # C: O(1)
    pub(crate) fn new(cur: &sched::Task, object: &Arc<sched::nt_object::NtObject>, report: IoReport) -> Option<Self> {
        // SAFETY: the issuing task is current; its mm slot is stable while it runs this service.
        let mm = unsafe { cur.mm_ref() }?.clone();
        let event = if report.event == 0 || report.event > u32::MAX as u64 { None } else {
            cur.thread_group.nt_handles().get(sched::nt_object::NtHandle::from_raw(report.event as u32), EVENT_MODIFY_STATE)
                .and_then(|object| object.event())
        };
        let port = object.file_completion();
        // An operation on a port-bound object reports through the port; one
        // that also names an APC is refused (STATUS_INVALID_PARAMETER).
        if port.is_some() && report.apc != 0 { return None; }
        let thread = sched::nt_apc::ApcThread::new(sched::registry::lookup(cur.tid)?);
        let skip_immediate = object.completion_modes() & sched::nt_object::FILE_SKIP_COMPLETION_PORT_ON_SUCCESS != 0;
        let fd_sync = object.sync().map(|sync| (Arc::downgrade(object), sync));
        Some(Self { mm, event, fd_sync, completion_object: Arc::downgrade(object), port, skip_immediate, thread, report })
    }

    /// Capture a report whose event the service resolved itself (a private
    /// event of a synchronous request, or a caller event) and which posts
    /// to no completion port. # C: O(1)
    pub(crate) fn with_event(cur: &sched::Task, event: Arc<sched::nt_object::NtEvent>, report: IoReport) -> Option<Self> {
        // SAFETY: the issuing task is current; its mm slot is stable while it runs this service.
        let mm = unsafe { cur.mm_ref() }?.clone();
        let thread = sched::nt_apc::ApcThread::new(sched::registry::lookup(cur.tid)?);
        Some(Self { mm, event: Some(event), fd_sync: None, completion_object: Weak::new(), port: None, skip_immediate: false, thread, report })
    }

    /// The caller's event is reset when the operation is created, and the
    /// object's sync while it is queued. # C: O(1)
    pub(crate) fn arm(&self) {
        if let Some(event) = &self.event { event.reset(); }
        if let Some(sync) = self.object_sync() { sync.reset(); }
    }

    /// Deliver an operation that completed before the service returned:
    /// no packet when the object skips the port on success. # C: O(data)
    pub(crate) fn deliver_immediate(mut self, status: u32, information: u64, data: &[u8]) {
        if self.skip_immediate { self.port = None; }
        self.deliver(status, information, data);
    }

    /// The object's sync while the object signals it: setting
    /// `FILE_SKIP_SET_EVENT_ON_HANDLE` stops this for operations already
    /// queued too. # C: O(1)
    fn object_sync(&self) -> Option<&Arc<sched::nt_object::NtEvent>> {
        let (object, sync) = self.fd_sync.as_ref()?;
        crate::nt_file_completion_policy::signals_handle(object.upgrade().map(|object| object.completion_modes())).then_some(sync)
    }

    /// End an operation that reports nothing: only its waiters are released,
    /// the caller's event or else the object's sync. # C: O(1)
    pub(crate) fn release_waiters(self) {
        match (&self.event, self.object_sync()) {
            (Some(event), _) => { event.set(); }
            (None, Some(sync)) => { sync.set(); }
            (None, None) => {}
        }
    }

    /// Write `bytes` to `va` in the issuing process, ahead of the report
    /// (scattered receive data, a returned address). # C: O(bytes)
    pub(crate) fn write(&self, va: u64, bytes: &[u8]) { write_user(&self.mm, va, bytes); }

    /// Write `data`, the status block, then APC or port, then event. # C: O(data)
    pub(crate) fn deliver(self, status: u32, information: u64, data: &[u8]) { self.deliver_with(status, information, data, || {}); }

    /// `deliver`, running `retire` once the status block is written and
    /// before the APC is queued: a synchronous issuer that waits alertably
    /// sees its operation retired before it can see the operation's own APC,
    /// so the APC never ends that wait as `STATUS_USER_APC`. # C: O(data)
    pub(crate) fn deliver_with(self, status: u32, information: u64, data: &[u8], retire: impl FnOnce()) {
        let port = (!self.skip_immediate).then(|| self.port.clone().or_else(|| self.completion_object.upgrade().and_then(|object| object.file_completion()))).flatten();
        let report = self.report;
        if !data.is_empty() && report.buffer != 0 { write_user(&self.mm, report.buffer, data); }
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&u64::from(status).to_le_bytes());
        block[8..].copy_from_slice(&information.to_le_bytes());
        if report.io_status != 0 { write_user(&self.mm, report.io_status, &block); }
        retire();
        if report.apc != 0 {
            let apc = sched::nt_apc::Apc { routine: report.apc, argument1: report.apc_context, argument2: report.io_status, argument3: 0, flags: 0 };
            let _ = self.thread.queue(apc);
        } else if report.apc_context != 0 {
            if let Some((port, key)) = port {
                port.post(sched::nt_object::NtCompletionPacket { key, overlapped: report.apc_context, status, information });
            }
        }
        match (&self.event, self.object_sync()) {
            (Some(event), _) => { event.set(); }
            (None, Some(sync)) => { sync.set(); }
            (None, None) => {}
        }
    }
}

/// Copy `bytes` to `va` in `mm`: through the caller's own mapping when `mm`
/// is current, else through the target address space's page tables.
fn write_user(mm: &Arc<vmm::AddressSpace>, va: u64, bytes: &[u8]) {
    // SAFETY: the running task's mm slot is stable while it runs this completion.
    let current = sched::live::current().and_then(|cur| unsafe { cur.mm_ref() }.cloned());
    match crate::nt_io_route::route(current.as_ref(), mm) {
        crate::nt_io_route::Route::Local => { let _ = uaccess::copy_to_user(va, bytes); }
        crate::nt_io_route::Route::Remote => { crate::nt_process_memory::write_remote(mm, va, bytes); }
    }
}
