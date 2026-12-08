// The virtio face of a 9P session.
//
// One request occupies one descriptor chain: the encoded T-message as a
// device-READABLE run, then the reply staging buffer as a device-WRITABLE run.
// The device fills the second and reports how many bytes it wrote. The request
// is the chain's token (`inflight`): whichever submitter retires a used entry
// completes that chain's owner and wakes the rest, so no submitter depends on
// popping its own entry.

extern crate alloc;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use ninep::client::req::Request;
use ninep::err::{NpError, NpResult};
use ninep::transport::{ReplySink, Transport};
use sync::{Spinlock, TaskList as DriverLockClass};

use crate::consts::BUFFER_BYTES;
use crate::inflight::{finish, InFlight};
use crate::registry::{self, DeviceHandle, RequestStaging};

/// A 9P session bound to one virtio-9p device.
pub struct Virtio9pTransport {
    device_key: virtio::VirtioChildDeviceKey,
    dev: DeviceHandle,
    sink: Spinlock<Option<Weak<dyn ReplySink>>, DriverLockClass>,
    /// Serialises only queue publication and used-ring retirement. Request
    /// buffers are private, so the expensive device wait happens outside it.
    queue: Spinlock<(), DriverLockClass>,
    /// Chain ownership until the matching used entry retires; the staging is
    /// freed only then, because the device may write it until that moment.
    inflight: Spinlock<InFlight<RequestStaging>, DriverLockClass>,
    /// Used entries retired so far: a submitter waiting for ring space waits
    /// for this to move.
    retired: AtomicU64,
}

/// Outcome of one publication attempt.
enum Publish {
    Done,
    Full(RequestStaging),
}

impl Virtio9pTransport {
    /// Claim the device named `tag` for a session. `None` when no device
    /// carries that tag or a mount already holds it. # C: O(N_devices)
    pub fn claim(tag: &str) -> Option<Arc<Self>> {
        let dev = registry::claim(tag)?;
        let device_key = dev.lock().device_key;
        Some(Arc::new(Self {
            device_key, dev,
            sink: Spinlock::new(None),
            queue: Spinlock::new(()),
            inflight: Spinlock::new(InFlight::new()),
            retired: AtomicU64::new(0),
        }))
    }

    /// The device this session speaks to. # C: O(1)
    pub fn device_key(&self) -> virtio::VirtioChildDeviceKey { self.device_key }

    /// Publish `req` on a fresh chain and record it as the chain's owner before
    /// the queue lock drops, so a reaper can never pop an ownerless head.
    /// # C: O(frame)
    fn publish(&self, staging: RequestStaging, req: &Arc<Request>) -> NpResult<Publish> {
        let out = &req.tc;
        let _queue = self.queue.lock();
        let mut s = self.dev.lock();
        if s.shutdown { registry::free_request_staging(staging); return Err(NpError::Disconnected); }
        let hhdm = s.hhdm;
        let tx = hhdm.wrapping_add(staging.tx_pa) as *mut u8;
        // SAFETY: this request owns the private staging frame until its
        // matching used entry is retired; `out` was size-checked by `submit`.
        unsafe { for (i, b) in out.iter().enumerate() { core::ptr::write_volatile(tx.add(i), *b); } }
        virtio::dma::clean_to_device(hhdm.wrapping_add(staging.tx_pa), out.len());
        let Some(q) = s.requestq.as_mut() else { registry::free_request_staging(staging); return Err(NpError::Disconnected) };
        let segs = [
            virtio::SplitQueueSeg { dma: staging.tx_dma, len: out.len() as u32, device_writes: false },
            virtio::SplitQueueSeg { dma: staging.rx_dma, len: BUFFER_BYTES as u32, device_writes: true },
        ];
        match q.submit(&segs) {
            Ok(head) => { self.inflight.lock().track(head, staging, req.clone()); Ok(Publish::Done) }
            Err(virtio::SplitQueueError::NoDescriptors) => Ok(Publish::Full(staging)),
            Err(_) => { registry::free_request_staging(staging); Err(NpError::Disconnected) }
        }
    }

    /// Retire every used entry, completing each chain's owner, then wake every
    /// submitter so the ones whose request completed here see it.
    /// # C: O(N_used * frame)
    fn reap(&self) -> NpResult<()> {
        let mut any = false;
        let result = loop {
            let (hhdm, used, owner) = {
                let _queue = self.queue.lock();
                let mut s = self.dev.lock();
                let hhdm = s.hhdm;
                let Some(q) = s.requestq.as_mut() else { break Err(NpError::Disconnected) };
                let used = match q.pop_used() {
                    Ok(Some(used)) => used,
                    Ok(None) => break Ok(()),
                    Err(_) => break Err(NpError::Disconnected),
                };
                // Ownership leaves the table under the queue lock that the
                // pop held, so no other reaper can claim the same chain.
                (hhdm, used, self.inflight.lock().retire(used.head))
            };
            any = true;
            self.retired.fetch_add(1, Ordering::AcqRel);
            let Some(owner) = owner else { continue };
            let sink = self.sink.lock().clone().and_then(|w| w.upgrade());
            finish(owner, |st| {
                virtio::dma::invalidate_from_device(hhdm.wrapping_add(st.rx_pa), BUFFER_BYTES);
                Self::read_reply(hhdm, st, used.len as usize)
            }, registry::free_request_staging, sink);
        };
        #[cfg(target_os = "oxide-kernel")]
        if any { registry::wake_completions(); }
        #[cfg(not(target_os = "oxide-kernel"))]
        let _ = any;
        result
    }

    #[cfg(target_os = "oxide-kernel")]
    fn any_used(&self) -> bool {
        let s = self.dev.lock();
        s.requestq.as_ref().map_or(true, |q| q.has_used())
    }

    /// Park until a used entry is published or `done` holds. Only a fatal
    /// signal ends it early (`false`), the same killable wait the client uses.
    /// # Sleeps: yes
    #[cfg(target_os = "oxide-kernel")]
    fn wait_used(&self, mut done: impl FnMut() -> bool) -> bool {
        if sched::live::global().is_none() || sched::live::current().is_none() {
            core::hint::spin_loop();
            return true;
        }
        // SAFETY: process context, no queue/device lock held; the IRQ handler
        // and `reap` only wake this list and take neither lock while waking.
        let outcome = unsafe {
            sched::live::wait_event(registry::completion_waiters(), ninep::client::rpc::REPLY_WAIT,
                0, || 0, || done() || self.any_used())
        };
        outcome != sched::WaitOutcome::Interrupted
    }

    #[cfg(not(target_os = "oxide-kernel"))]
    fn wait_used(&self, _done: impl FnMut() -> bool) -> bool { core::hint::spin_loop(); true }

    fn read_reply(hhdm: u64, staging: &registry::RequestStaging, written: usize) -> NpResult<Vec<u8>> {
        // The device-reported length is clamped before it bounds any access,
        // and the frame's own size field is checked against it.
        let avail = written.min(BUFFER_BYTES);
        if avail < ninep::uapi::limits::HDRSZ { return Err(NpError::BadMessage); }
        let rx = hhdm.wrapping_add(staging.rx_pa) as *const u8;
        let mut head = [0u8; 4];
        for (i, slot) in head.iter_mut().enumerate() {
            // SAFETY: the caller holds this request's staging ownership;
            // `i < 4 <= HDRSZ <= avail <= BUFFER_BYTES`.
            *slot = unsafe { core::ptr::read_volatile(rx.add(i)) };
        }
        let declared = u32::from_le_bytes(head) as usize;
        if declared < ninep::uapi::limits::HDRSZ || declared > avail {
            return Err(NpError::BadMessage);
        }
        let mut frame = Vec::new();
        frame.try_reserve_exact(declared).map_err(|_| NpError::NoMemory)?;
        for i in 0..declared {
            // SAFETY: `i < declared <= avail <= BUFFER_BYTES`.
            frame.push(unsafe { core::ptr::read_volatile(rx.add(i)) });
        }
        Ok(frame)
    }
}

impl Transport for Virtio9pTransport {
    /// # C: O(1)
    fn attach_sink(&self, sink: Weak<dyn ReplySink>) { *self.sink.lock() = Some(sink); }

    /// Publish `req` and wait for its chain to retire, reaping whatever else
    /// retired meanwhile. A full ring waits for a retirement, as the device
    /// frees descriptors only by completing chains. A fatal signal ends either
    /// wait with the request still owned here; the client then flushes it.
    /// # C: O(frame) + park
    fn submit(&self, req: &Arc<Request>) -> NpResult<()> {
        if req.tc.len() > BUFFER_BYTES { return Err(NpError::MsgTooLarge); }
        let mut staging = registry::alloc_request_staging(self.device_key).ok_or(NpError::NoMemory)?;
        loop {
            let seen = self.retired.load(Ordering::Acquire);
            match self.publish(staging, req)? {
                Publish::Done => break,
                Publish::Full(back) => staging = back,
            }
            if let Err(e) = self.reap() { registry::free_request_staging(staging); return Err(e); }
            if !self.wait_used(|| self.retired.load(Ordering::Acquire) != seen) {
                registry::free_request_staging(staging);
                return Err(NpError::Interrupted);
            }
        }
        loop {
            self.reap()?;
            if req.is_done() { return Ok(()); }
            if !self.wait_used(|| req.is_done()) { return Err(NpError::Interrupted); }
        }
    }

    /// A request still riding a chain can only be abandoned by `Tflush`; one
    /// whose chain retired (or never published) has nothing left to withdraw.
    /// # C: O(N_inflight)
    fn try_cancel(&self, req: &Arc<Request>) -> bool { self.inflight.lock().holds(req) }

    /// # C: O(1)
    fn max_msize(&self) -> u32 { BUFFER_BYTES as u32 }

    /// # C: O(1)
    fn is_connected(&self) -> bool { !self.dev.lock().shutdown }

    /// # C: O(N_devices)
    fn shutdown(&self) { registry::unclaim(self.device_key); }
}

impl Drop for Virtio9pTransport {
    fn drop(&mut self) {
        let owners = self.inflight.lock().take_all();
        if !owners.is_empty() { let _ = registry::shutdown(self.device_key); }
        for o in owners {
            if !o.req.is_done() { o.req.fail(); }
            registry::free_request_staging(o.staging);
        }
        registry::unclaim(self.device_key);
    }
}
