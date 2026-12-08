// The virtio face of a FUSE connection.
//
// virtiofs is FUSE with a different courier. One request occupies one
// descriptor chain: the encoded `fuse_in_header` plus body as a device-READABLE
// run, then the reply staging buffer as a device-WRITABLE run. Nothing here
// knows what a FUSE opcode means — the connection above the seam owns all of
// that, and owns it exactly once for both transports. The request is the
// chain's token (`inflight`): whichever submitter retires a used entry
// completes that chain's owner and wakes the rest, so no submitter depends on
// popping its own entry.

extern crate alloc;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use fuse_transport::{FuseReplySink, FuseTransportOps};
use sync::{Spinlock, TaskList as DriverLockClass};

use crate::consts::{BUFFER_BYTES, HIPRIO_QUEUE, REQUEST_QUEUE};
use crate::inflight::{finish, ChainKey, InFlight};
use crate::registry::{self, DeviceHandle, RequestStaging};

/// `fuse_in_header.unique`: bytes 8..16, after `len[4] opcode[4]`.
const FUSE_HEADER_UNIQUE: core::ops::Range<usize> = 8..16;

/// The `unique` a request's reply must carry, read from its `fuse_in_header`
/// so the chain's owner is named without the transport knowing any opcode.
/// # C: O(1)
fn request_unique(msg: &[u8]) -> Option<u64> {
    let mut b = [0u8; 8];
    b.copy_from_slice(msg.get(FUSE_HEADER_UNIQUE)?);
    Some(u64::from_le_bytes(b))
}

/// State a submitter parks in for its chain: only a fatal signal ends it, as
/// a FUSE request wait is killable. An ordinary signal must not abandon a
/// request the device is still answering.
#[cfg(target_os = "oxide-kernel")]
const CHAIN_WAIT: sched::WaitState = sched::WaitState::Killable;

/// Which queue a message goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    /// Ordinary request; a reply is expected.
    Request,
    /// FORGET or INTERRUPT: no reply, and it must not queue behind a request a
    /// caller is blocked on.
    HiPrio,
}

/// Why a send ended without its chain retiring.
enum SendErr {
    /// The device or its queue is gone; the connection must be told.
    Disconnected,
    /// A fatal signal ended the wait; the chain stays owned until it retires.
    Interrupted,
}

/// Outcome of one publication attempt.
enum Publish {
    Done(u64),
    Full(RequestStaging),
}

/// A FUSE connection bound to one virtiofs device.
pub struct VirtioFsTransport {
    device_key: virtio::VirtioChildDeviceKey,
    dev: DeviceHandle,
    sink: Spinlock<Option<Weak<dyn FuseReplySink>>, DriverLockClass>,
    /// Serialises only queue publication and used-ring retirement. Request
    /// buffers are private, so the device wait happens outside it.
    queue: Spinlock<(), DriverLockClass>,
    /// Chain ownership until the matching used entry retires; the staging is
    /// freed only then, because the device may write it until that moment.
    inflight: Spinlock<InFlight<RequestStaging>, DriverLockClass>,
    /// Used entries retired so far: a submitter waiting for ring space waits
    /// for this to move.
    retired: AtomicU64,
}

impl VirtioFsTransport {
    /// Claim the device named `tag`. `None` when no device carries that tag or
    /// a mount already holds it. # C: O(N_devices)
    pub fn claim(tag: &str) -> Option<Arc<Self>> {
        let dev = registry::claim(tag)?;
        let device_key = dev.lock().device_key;
        Some(Arc::new(Self {
            device_key, dev, sink: Spinlock::new(None),
            queue: Spinlock::new(()),
            inflight: Spinlock::new(InFlight::new()),
            retired: AtomicU64::new(0),
        }))
    }

    /// The device this connection speaks to. # C: O(1)
    pub fn device_key(&self) -> virtio::VirtioChildDeviceKey { self.device_key }

    /// Publish `out` on a fresh chain of queue `queue_index` and record its
    /// owner before the queue lock drops, so a reaper can never pop an
    /// ownerless head. # C: O(msg)
    fn publish(&self, staging: RequestStaging, out: &[u8], lane: Lane, queue_index: u16)
        -> Result<Publish, SendErr>
    {
        let _queue = self.queue.lock();
        let mut s = self.dev.lock();
        if s.shutdown { registry::free_request_staging(staging); return Err(SendErr::Disconnected); }
        let hhdm = s.hhdm;
        let tx = hhdm.wrapping_add(staging.tx_pa) as *mut u8;
        // SAFETY: this request owns its private staging frame until the
        // matching used entry retires; `out` was size-checked by `send`.
        unsafe { for (i, b) in out.iter().enumerate() { core::ptr::write_volatile(tx.add(i), *b); } }
        virtio::dma::clean_to_device(hhdm.wrapping_add(staging.tx_pa), out.len());
        let q = match lane {
            Lane::Request => s.requestq.iter_mut().find(|(index, _)| *index == queue_index).map(|(_, q)| q),
            Lane::HiPrio => s.hiprioq.as_mut(),
        };
        let Some(q) = q else { registry::free_request_staging(staging); return Err(SendErr::Disconnected) };
        let readable = virtio::SplitQueueSeg { dma: staging.tx_dma, len: out.len() as u32, device_writes: false };
        let writable = virtio::SplitQueueSeg { dma: staging.rx_dma, len: BUFFER_BYTES as u32, device_writes: true };
        let head = match lane {
            Lane::Request => q.submit(&[readable, writable]),
            Lane::HiPrio => q.submit(&[readable]),
        };
        let unique = match lane {
            Lane::Request => request_unique(out),
            Lane::HiPrio => None,
        };
        match head {
            Ok(head) => {
                let key = ChainKey { queue: queue_index, head };
                Ok(Publish::Done(self.inflight.lock().track(key, staging, unique)))
            }
            Err(virtio::SplitQueueError::NoDescriptors) => Ok(Publish::Full(staging)),
            Err(_) => { registry::free_request_staging(staging); Err(SendErr::Disconnected) }
        }
    }

    /// Retire every used entry on every queue, completing each chain's owner,
    /// then wake every submitter so the ones whose chain retired here see it.
    /// # C: O(N_used * frame)
    fn reap(&self) -> Result<(), SendErr> {
        let mut any = false;
        let mut result = Ok(());
        for queue_index in self.queue_indices() {
            loop {
                let (hhdm, used, owner) = {
                    let _queue = self.queue.lock();
                    let mut s = self.dev.lock();
                    let hhdm = s.hhdm;
                    let q = if queue_index == HIPRIO_QUEUE { s.hiprioq.as_mut() } else {
                        s.requestq.iter_mut().find(|(index, _)| *index == queue_index).map(|(_, q)| q)
                    };
                    let Some(q) = q else { result = Err(SendErr::Disconnected); break };
                    let used = match q.pop_used() {
                        Ok(Some(used)) => used,
                        Ok(None) => break,
                        Err(_) => { result = Err(SendErr::Disconnected); break }
                    };
                    // Ownership leaves the table under the queue lock that the
                    // pop held, so no other reaper can claim the same chain.
                    let key = ChainKey { queue: queue_index, head: used.head };
                    (hhdm, used, self.inflight.lock().retire(key))
                };
                any = true;
                self.retired.fetch_add(1, Ordering::AcqRel);
                let Some(owner) = owner else { continue };
                let sink = self.sink.lock().clone().and_then(|w| w.upgrade());
                finish(owner, |st| {
                    virtio::dma::invalidate_from_device(hhdm.wrapping_add(st.rx_pa), BUFFER_BYTES);
                    Self::read_reply(hhdm, st, used.len as usize)
                }, registry::free_request_staging, sink);
            }
        }
        #[cfg(target_os = "oxide-kernel")]
        if any { registry::wake_completions(); }
        #[cfg(not(target_os = "oxide-kernel"))]
        let _ = any;
        result
    }

    /// Every virtqueue this connection publishes on. # C: O(N_queues)
    fn queue_indices(&self) -> Vec<u16> {
        let s = self.dev.lock();
        s.hiprioq.iter().map(|_| HIPRIO_QUEUE).chain(s.requestq.iter().map(|(index, _)| *index)).collect()
    }

    /// Place `out` on `lane` and wait until its chain retires, reaping whatever
    /// else retired meanwhile; the reply reaches the connection through
    /// `finish`. A full ring waits for a retirement, as the device frees
    /// descriptors only by completing chains. # C: O(msg) + park
    fn send(&self, out: &[u8], lane: Lane) -> Result<(), SendErr> {
        if out.len() > BUFFER_BYTES { return Err(SendErr::Disconnected); }
        let mut staging = registry::alloc_request_staging(self.device_key).ok_or(SendErr::Disconnected)?;
        let queue_index = if lane == Lane::HiPrio { HIPRIO_QUEUE } else { self.select_request_queue() };
        let seq = loop {
            let seen = self.retired.load(Ordering::Acquire);
            match self.publish(staging, out, lane, queue_index)? {
                Publish::Done(seq) => break seq,
                Publish::Full(back) => staging = back,
            }
            if let Err(e) = self.reap() { registry::free_request_staging(staging); return Err(e); }
            if !self.wait_used(|| self.retired.load(Ordering::Acquire) != seen) {
                registry::free_request_staging(staging);
                return Err(SendErr::Interrupted);
            }
        };
        loop {
            self.reap()?;
            if !self.inflight.lock().holds(seq) { return Ok(()); }
            if !self.wait_used(|| !self.inflight.lock().holds(seq)) { return Err(SendErr::Interrupted); }
        }
    }

    fn select_request_queue(&self) -> u16 {
        let s = self.dev.lock();
        let count = s.requestq.len();
        if count == 0 { return REQUEST_QUEUE; }
        #[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
        {
            use hal::CpuOps;
            return s.requestq[hal_x86_64::X86CpuOps::current_cpu() as usize % count].0;
        }
        #[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
        {
            use hal::CpuOps;
            return s.requestq[hal_aarch64::ArmCpuOps::current_cpu() as usize % count].0;
        }
        #[cfg(not(target_os = "oxide-kernel"))]
        { s.requestq[0].0 }
    }

    #[cfg(target_os = "oxide-kernel")]
    fn any_used(&self) -> bool {
        let s = self.dev.lock();
        if s.hiprioq.as_ref().is_some_and(|q| q.has_used()) { return true; }
        s.requestq.is_empty() || s.requestq.iter().any(|(_, q)| q.has_used())
    }

    /// Park until a used entry is published or `done` holds. Only a fatal
    /// signal ends it early (`false`). No deadline: a device that is slow to
    /// answer is waited for, as Linux waits for a FUSE reply.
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
            sched::live::wait_event(registry::completion_waiters(), CHAIN_WAIT, 0, || 0,
                || done() || self.any_used())
        };
        outcome != sched::WaitOutcome::Interrupted
    }

    #[cfg(not(target_os = "oxide-kernel"))]
    fn wait_used(&self, _done: impl FnMut() -> bool) -> bool { core::hint::spin_loop(); true }

    /// Copy the reply the device reported writing. Its header is verified by
    /// the connection (`FuseReplySink::complete`); here only the device's own
    /// length is bounded, and a length past the buffer is unreadable.
    fn read_reply(hhdm: u64, staging: &RequestStaging, written: usize) -> Option<Vec<u8>> {
        if written > BUFFER_BYTES { return None; }
        let rx = hhdm.wrapping_add(staging.rx_pa) as *const u8;
        let mut frame = Vec::new();
        frame.try_reserve_exact(written).ok()?;
        for i in 0..written {
            // SAFETY: the caller holds this chain's staging ownership;
            // `i < written <= BUFFER_BYTES`.
            frame.push(unsafe { core::ptr::read_volatile(rx.add(i)) });
        }
        Some(frame)
    }

    /// Tell the connection the device is gone: its callers are parked and only
    /// an abort wakes them. # C: O(N_inflight)
    fn disconnect(&self) {
        let sink = self.sink.lock().clone();
        if let Some(s) = sink.and_then(|w| w.upgrade()) { s.disconnect(); }
    }
}

impl FuseTransportOps for VirtioFsTransport {
    /// # C: O(1)
    fn attach_sink(&self, sink: Weak<dyn FuseReplySink>) { *self.sink.lock() = Some(sink); }

    /// Returns once the request's chain retired (its reply is then with the
    /// connection), or a fatal signal ended the wait — the connection's own
    /// reply wait then returns for the dying caller. # C: O(msg) + park
    fn send_req(&self, msg: &[u8]) {
        if let Err(SendErr::Disconnected) = self.send(msg, Lane::Request) { self.disconnect(); }
    }

    /// A FORGET expects no reply and rides the priority queue, so a backlog of
    /// them cannot queue ahead of a request a caller is blocked on. # C: O(msg)
    fn send_forget(&self, msg: &[u8]) { let _ = self.send(msg, Lane::HiPrio); }

    /// # C: O(1)
    fn max_message(&self) -> u32 { BUFFER_BYTES as u32 }

    /// # C: O(N_devices)
    fn release(&self) { registry::unclaim(self.device_key); }
}

impl Drop for VirtioFsTransport {
    fn drop(&mut self) {
        let owners = self.inflight.lock().take_all();
        if !owners.is_empty() { let _ = registry::shutdown(self.device_key); }
        for o in owners { registry::free_request_staging(o.staging); }
        registry::unclaim(self.device_key);
    }
}
