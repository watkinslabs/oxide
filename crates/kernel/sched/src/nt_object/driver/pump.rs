//! The host's request pump (`31gi§4`): answer the IRP the host holds,
//! reclaim dead kernel objects, hand out the next IRP; and the host's
//! late completion of a pending IRP.

use alloc::{sync::Arc, vec::Vec};
use super::super::{NtHandle, NtHandleTable, NtObject};
use super::irp::{NtIrp, Requester};
use super::kernel_objects::KernelKey;
use super::manager::{Deferred, NtDeviceManager};
use super::uapi::*;

/// The host's report on the IRP it held, from the pump request.
pub struct HostAnswer<'a> {
    /// The host finished the IRP before returning: its handle to that IRP,
    /// which the answer closes when an IRP is current.
    pub prev: Option<NtHandle>,
    pub status: u32,
    pub user_ptr: u64,
    pub pending: bool,
    pub iosb_status: u32,
    pub result: u32,
    pub data: &'a [u8],
}

/// The pumping host: its handle table, its thread and reply space.
pub struct PumpHost<'a> { pub table: &'a NtHandleTable, pub thread: &'a crate::Task, pub reply_max: usize }

/// What one pump call returns.
#[derive(Debug, Eq, PartialEq)]
pub enum NextRequest {
    Request { params: [u8; IRP_PARAMS_BYTES], next: u32, client_tid: u32, client_thread: u64, in_size: u32, input: Vec<u8> },
    /// The next IRP's input needs `in_size` bytes of reply space; it stays queued.
    Overflow { in_size: u32 },
    /// Nothing is queued.
    Pending,
    Error(u32),
}

const HANDLE_ACCESS_ALL: u32 = 0;

impl NtDeviceManager {
    /// One `get_next_device_request`. Host handles the pump closes (the
    /// answered IRP's `prev` handle and a CREATE's file handle, only while an
    /// IRP is current) are closed here, after the manager lock drops.
    /// # C: O(N_map + N_queue)
    pub fn next_request(self: &Arc<Self>, answer: HostAnswer<'_>, host: PumpHost<'_>) -> NextRequest {
        let mut out = Deferred::default();
        let mut closes: Vec<NtHandle> = Vec::new();
        let next = {
            let mut st = self.state.lock();
            if !st.live { return NextRequest::Error(STATUS_INVALID_HANDLE); }
            if let Some((irp, create_handle)) = st.current.take() {
                // Its last reference (and its requester's) drops after the lock.
                out.irps.push(Arc::clone(&irp));
                if irp.call().awaited() {
                    irp.answer(answer.user_ptr, answer.pending);
                    if answer.prev.is_some() {
                        Self::finish(&mut st, &irp, answer.iosb_status, answer.data, u64::from(answer.result), &mut out);
                    } else if irp.is_canceled() { self.cancel_known(&mut st, &irp); }
                } else {
                    irp.answer(answer.user_ptr, false);
                    Self::finish(&mut st, &irp, answer.status, &[], 0, &mut out);
                }
                if let Some(handle) = create_handle { closes.push(handle); }
                closes.extend(answer.prev);
            }
            self.reclaim_locked(&mut st);
            let next = self.hand_out(&mut st, &host, &mut closes);
            self.reset_if_idle(&st);
            next
        };
        for handle in closes { let _ = host.table.close(handle); }
        out.run();
        // References the answer released die only now; their FREE is
        // queued before the host pumps again.
        let mut st = self.state.lock();
        if st.live { self.reclaim_locked(&mut st); }
        drop(st);
        next
    }

    fn reclaim_locked(self: &Arc<Self>, st: &mut super::manager::State) {
        for ptr in st.objects.sweep() {
            let free = NtIrp::new(IrpCall::Free { obj: ptr }, Arc::downgrade(self), None, None, None, Vec::new(), 0, None);
            self.enqueue(st, free);
        }
    }

    fn hand_out(self: &Arc<Self>, st: &mut super::manager::State, host: &PumpHost<'_>, closes: &mut Vec<NtHandle>) -> NextRequest {
        let Some(irp) = st.queue.front().cloned() else { return NextRequest::Pending; };
        // An IRP with no requester names the host's own thread.
        let thread: &crate::Task = irp.requester().map_or(host.thread, |requester| requester.thread());
        let client_thread = st.objects.ptr_of(KernelKey::thread(thread));
        if irp.in_size() as usize > host.reply_max { return NextRequest::Overflow { in_size: irp.in_size() }; }
        let file = irp.file();
        let next = match &file {
            Some(_) => match host.table.insert(NtObject::new_irp_handle(super::super::namespace::next_object_id(), Arc::clone(&irp)), HANDLE_ACCESS_ALL) {
                Some(handle) => Some(handle),
                None => return NextRequest::Error(STATUS_NO_MEMORY),
            },
            None => None,
        };
        let file_ptr = file.as_ref().map_or(0, |file| st.objects.ptr_of(super::kernel_objects::key_of(file)));
        let (device_ptr, create_handle) = match (irp.call(), &file) {
            (IrpCall::Create { access, .. }, Some(file)) => {
                let device = file.device_file().map(|open| Arc::clone(open.device()));
                let device_ptr = device.as_ref().map_or(0, |device| st.objects.ptr_of(super::kernel_objects::key_of(device)));
                match host.table.insert(Arc::clone(file), access) {
                    Some(handle) => (device_ptr, Some(handle)),
                    None => { closes.extend(next); return NextRequest::Error(STATUS_NO_MEMORY); }
                }
            }
            _ => (0, None),
        };
        let params = irp.call().encode(device_ptr, create_handle.map_or(0, NtHandle::raw), file_ptr, irp.out_size());
        let input = irp.take_input();
        st.queue.pop_front();
        if file.is_some() { st.current = Some((Arc::clone(&irp), create_handle)); }
        NextRequest::Request { params, next: next.map_or(0, NtHandle::raw), client_tid: thread.tid, client_thread, in_size: irp.in_size(), input }
    }

    /// `set_irp_result` on IRP `irp`: finish it with the host's late
    /// result. Finishing twice is a no-op. # C: O(N_inflight + data)
    pub fn set_irp_result(irp: &Arc<NtIrp>, status: u32, data: &[u8], information: u64) {
        let Some(manager) = irp.manager() else { return; };
        let mut out = Deferred::default();
        {
            let mut st = manager.state.lock();
            Self::finish(&mut st, irp, status, data, information, &mut out);
        }
        out.run();
    }

    /// Requester for thread `task`: a counted reference taken through the
    /// registry. `None` once `task` is unpublished (a retiring non-leader
    /// closing its process's handles), which names the host thread as an
    /// IRP with no thread does. # C: O(log N_tasks)
    pub fn requester(task: &crate::Task) -> Option<Requester> { crate::registry::lookup(task.tid).map(Requester::new) }
}
