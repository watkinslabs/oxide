//! Runtime command slots on the wire: one command's header, an optional
//! payload descriptor, and a reply sized to the command, published without a
//! kick. A payload longer than the slot travels in its own contiguous run,
//! released once the device answered.

use super::runtime_queue::layout::{DATA_OFF, HEADER_BYTES, INLINE_PAYLOAD_BYTES, MAX_RESP_BYTES, RESP_OFF};
use super::runtime_queue::RuntimeCmd;

/// Largest command stream one SUBMIT_3D carries.
pub const MAX_PAYLOAD_BYTES: usize = crate::MAX_COMMAND_BYTES as usize;

/// Why a command did not reach the ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SlotSubmitError {
    /// No free descriptors: retry once the device returned some.
    Full,
    /// This command cannot be carried (encoding or payload run); it fails alone.
    Refused,
    /// The ring itself is broken.
    Transport,
}

fn ring_error(e: virtio::SplitQueueError) -> SlotSubmitError {
    match e {
        virtio::SplitQueueError::NoDescriptors => SlotSubmitError::Full,
        virtio::SplitQueueError::EmptyChain => SlotSubmitError::Refused,
        _ => SlotSubmitError::Transport,
    }
}

/// Device-readable run holding one payload too long for the frame.
pub(super) struct PayloadRun { pa: u64, pub(super) dma: u64, bytes: usize, order: pmm::Order, bdf: pci::Bdf }

impl PayloadRun {
    /// Copy `data` into a fresh contiguous run mapped for the device.
    /// # C: O(len)
    fn copy_in(hhdm: u64, bdf: pci::Bdf, data: &[u8]) -> Option<Self> {
        let pages = data.len().div_ceil(hal::PAGE_SIZE_BYTES as usize).max(1);
        let order = pmm::Order(pages.next_power_of_two().trailing_zeros() as u8);
        let bytes = (hal::PAGE_SIZE_BYTES as usize) << order.0;
        let pa = pmm::setup::alloc_contig(order)?;
        let Some(dma) = iommu::map_dma(bdf, pa, bytes) else {
            // SAFETY: the run was just allocated at `order` and no device
            // mapping names it.
            unsafe { pmm::setup::free_contig(pa, order); }
            return None;
        };
        // SAFETY: `hhdm + pa` is the kernel view of the run just allocated,
        // `bytes >= data.len()`, and nothing else references it yet.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), hhdm.wrapping_add(pa) as *mut u8, data.len()); }
        Some(Self { pa, dma, bytes, order, bdf })
    }

    /// Return the run once the device answered the command naming it.
    pub(super) fn release(self) {
        if !iommu::unmap_dma(self.bdf, self.dma, self.bytes) { return; }
        // SAFETY: the device retired the only descriptor naming the run and
        // its mapping is gone; same order it was allocated at.
        unsafe { pmm::setup::free_contig(self.pa, self.order); }
    }
}

/// Encode `cmd` into its ctrl slot and publish the chain (no kick).
/// # Safety
/// `slot_va`/`slot_dma` name one free ctrl slot the caller owns; the caller
/// owns `ctrlq`.
pub(super) unsafe fn submit_ctrl_slot(slot_va: *mut u8, slot_dma: u64, dma_env: (u64, pci::Bdf), cmd: &RuntimeCmd,
    ctrlq: &mut virtio::VirtioSplitQueue) -> Result<(u16, Option<PayloadRun>), SlotSubmitError>
{
    let (data, resp_len) = (cmd.data(), cmd.resp_len());
    if data.len() > MAX_PAYLOAD_BYTES || resp_len == 0 || resp_len > MAX_RESP_BYTES { return Err(SlotSubmitError::Refused); }
    let run = if data.len() > INLINE_PAYLOAD_BYTES {
        Some(PayloadRun::copy_in(dma_env.0, dma_env.1, data).ok_or(SlotSubmitError::Refused)?)
    } else { None };
    // SAFETY: the caller's slot covers the layout in `layout`; every access
    // stays inside its own area of it.
    let hdr_len = unsafe {
        for k in 0..HEADER_BYTES { core::ptr::write_volatile(slot_va.add(k), 0); }
        for k in 0..MAX_RESP_BYTES { core::ptr::write_volatile(slot_va.add(RESP_OFF + k), 0); }
        if !data.is_empty() && run.is_none() {
            core::ptr::copy_nonoverlapping(data.as_ptr(), slot_va.add(DATA_OFF), data.len());
        }
        cmd.encode_ctrl(core::slice::from_raw_parts_mut(slot_va, HEADER_BYTES))
    };
    if hdr_len == 0 || hdr_len > HEADER_BYTES {
        if let Some(run) = run { run.release(); }
        return Err(SlotSubmitError::Refused);
    }
    let header = virtio::SplitQueueSeg { dma: slot_dma, len: hdr_len as u32, device_writes: false };
    let data_dma = run.as_ref().map_or(slot_dma + DATA_OFF as u64, |r| r.dma);
    let payload = virtio::SplitQueueSeg { dma: data_dma, len: data.len() as u32, device_writes: false };
    let reply = virtio::SplitQueueSeg { dma: slot_dma + RESP_OFF as u64, len: resp_len as u32, device_writes: true };
    let published = if data.is_empty() { ctrlq.submit_no_kick(&[header, reply]) }
        else { ctrlq.submit_no_kick(&[header, payload, reply]) };
    match published {
        Ok(head) => Ok((head, run)),
        Err(e) => {
            // Never published: no descriptor names the run.
            if let Some(run) = run { run.release(); }
            Err(ring_error(e))
        }
    }
}

/// Encode `cmd` into its cursor slot and publish it (no kick). Cursor
/// commands have no reply descriptor.
/// # Safety
/// `slot_va`/`slot_dma` name one free cursor slot of `slot_bytes` the caller
/// owns; the caller owns `cursorq`.
pub(super) unsafe fn submit_cursor_slot(slot_va: *mut u8, slot_dma: u64, slot_bytes: usize, cmd: &RuntimeCmd,
    cursorq: &mut virtio::VirtioSplitQueue) -> Result<u16, SlotSubmitError>
{
    // SAFETY: the caller's slot spans `slot_bytes`; scrub and encode stay in it.
    let len = unsafe {
        for k in 0..slot_bytes { core::ptr::write_volatile(slot_va.add(k), 0); }
        cmd.encode_cursor(core::slice::from_raw_parts_mut(slot_va, slot_bytes))
    };
    if len == 0 || len > slot_bytes { return Err(SlotSubmitError::Refused); }
    cursorq.submit_no_kick(&[virtio::SplitQueueSeg { dma: slot_dma, len: len as u32, device_writes: false }])
        .map_err(ring_error)
}

/// Reply bytes of a ctrl command the device answered. # C: O(1)
pub(super) fn ctrl_response<'a>(slot_va: *mut u8, resp_len: usize) -> &'a [u8] {
    // SAFETY: called after the used entry naming this slot was retired with
    // acquire ordering; the reply area lies inside the slot.
    unsafe { core::slice::from_raw_parts(slot_va.add(RESP_OFF), resp_len.min(MAX_RESP_BYTES)) }
}
