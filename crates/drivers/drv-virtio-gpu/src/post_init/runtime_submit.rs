//! Runtime CTRLQ submission: the exact command header, an optional payload
//! descriptor, and a reply sized to the command.
//!
//! Frame layout (4 KiB, worker-owned): header 0x000..0x100, cursor command
//! 0x100..0x200 (the cursor worker's), reply 0x200..0x230, payload
//! 0x400..0x1000. A longer payload travels in its own contiguous run,
//! released once the device answered.

use super::probe::{submit_raw_segments_wait, CompletionWaits, RESP_OFF};

/// Bytes of the CTRLQ header area.
const HEADER_BYTES: usize = 0x100;
/// Largest reply a runtime command receives.
const MAX_RESP_BYTES: usize = 0x30;
/// Payload area offset inside the frame.
const DATA_OFF: usize = 0x400;
/// Largest command stream one SUBMIT_3D carries.
pub const MAX_PAYLOAD_BYTES: usize = crate::MAX_COMMAND_BYTES as usize;
/// Payload bytes carried inside the command frame.
const INLINE_PAYLOAD_BYTES: usize = 0x1000 - DATA_OFF;

/// Device-readable run holding one payload too long for the frame.
pub(super) struct PayloadRun { pa: u64, dma: u64, bytes: usize, order: pmm::Order, bdf: pci::Bdf }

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
    fn release(self) {
        if !iommu::unmap_dma(self.bdf, self.dma, self.bytes) { return; }
        // SAFETY: the device retired the only descriptor naming the run and
        // its mapping is gone; same order it was allocated at.
        unsafe { pmm::setup::free_contig(self.pa, self.order); }
    }
}

/// Encode and submit one CTRLQ command, then sleep until it retires.
/// # Safety
/// Caller owns `ctrlq` and the live 4 KiB frame at `buf_va`/`buf_dma`, runs in
/// process context and holds no driver lock.
pub(super) unsafe fn submit_wait<F: FnOnce(&mut [u8]) -> usize>(
    buf_va: *mut u8, buf_dma: u64, dma_env: (u64, pci::Bdf), encode: F, data: &[u8], resp_len: usize,
    ctrlq: &mut virtio::VirtioSplitQueue, waits: &CompletionWaits<'_>,
) -> bool {
    if data.len() > MAX_PAYLOAD_BYTES || resp_len == 0 || resp_len > MAX_RESP_BYTES { return false; }
    let run = if data.len() > INLINE_PAYLOAD_BYTES {
        match PayloadRun::copy_in(dma_env.0, dma_env.1, data) { Some(run) => Some(run), None => return false }
    } else { None };
    // SAFETY: the caller's exclusive frame covers 0..0x1000; every slice below
    // stays inside its own area of the layout documented above.
    let hdr_len = unsafe {
        for k in 0..HEADER_BYTES { core::ptr::write_volatile(buf_va.add(k), 0); }
        for k in 0..MAX_RESP_BYTES { core::ptr::write_volatile(buf_va.add(RESP_OFF as usize + k), 0); }
        if !data.is_empty() && run.is_none() {
            core::ptr::copy_nonoverlapping(data.as_ptr(), buf_va.add(DATA_OFF), data.len());
        }
        encode(core::slice::from_raw_parts_mut(buf_va, HEADER_BYTES))
    };
    if hdr_len == 0 || hdr_len > HEADER_BYTES {
        if let Some(run) = run { run.release(); }
        return false;
    }
    let header = virtio::SplitQueueSeg { dma: buf_dma, len: hdr_len as u32, device_writes: false };
    let data_dma = run.as_ref().map_or(buf_dma + DATA_OFF as u64, |r| r.dma);
    let payload = virtio::SplitQueueSeg { dma: data_dma, len: data.len() as u32, device_writes: false };
    let reply = virtio::SplitQueueSeg { dma: buf_dma + RESP_OFF, len: resp_len as u32, device_writes: true };
    // SAFETY: forwarded caller contract; the descriptors name only this frame
    // and the payload run this call owns.
    let retired = unsafe {
        if data.is_empty() { submit_raw_segments_wait(&[header, reply], ctrlq, waits) }
        else { submit_raw_segments_wait(&[header, payload, reply], ctrlq, waits) }
    };
    // A command the device never answered may still read the run: it stays
    // allocated, as the quiesced queue's frame does.
    if retired { if let Some(run) = run { run.release(); } }
    retired
}

/// Reply bytes of the command that just retired. # C: O(1)
pub(super) fn response<'a>(buf_va: *mut u8, resp_len: usize) -> &'a [u8] {
    // SAFETY: called after `submit_wait` observed the used entry with acquire
    // ordering; the reply area lies inside the worker-owned frame.
    unsafe { core::slice::from_raw_parts(buf_va.add(RESP_OFF as usize), resp_len.min(MAX_RESP_BYTES)) }
}
