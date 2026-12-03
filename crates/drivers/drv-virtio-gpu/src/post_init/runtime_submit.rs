//! Runtime CTRLQ submission: the exact command header, an optional payload
//! descriptor, and a reply sized to the command.
//!
//! Frame layout (4 KiB, worker-owned): header 0x000..0x100, cursor command
//! 0x100..0x200 (the cursor worker's), reply 0x200..0x230, payload
//! 0x400..0x1000.

use super::probe::{submit_raw_segments_wait, CompletionWaits, RESP_OFF};

/// Bytes of the CTRLQ header area.
const HEADER_BYTES: usize = 0x100;
/// Largest reply a runtime command receives.
const MAX_RESP_BYTES: usize = 0x30;
/// Payload area offset inside the frame.
const DATA_OFF: usize = 0x400;
/// Largest command stream one SUBMIT_3D carries.
pub const MAX_PAYLOAD_BYTES: usize = crate::MAX_COMMAND_BYTES as usize;
const _: () = assert!(DATA_OFF + MAX_PAYLOAD_BYTES <= 0x1000);

/// Encode and submit one CTRLQ command, then sleep until it retires.
/// # Safety
/// Caller owns `ctrlq` and the live 4 KiB frame at `buf_va`/`buf_dma`, runs in
/// process context and holds no driver lock.
pub(super) unsafe fn submit_wait<F: FnOnce(&mut [u8]) -> usize>(
    buf_va: *mut u8, buf_dma: u64, encode: F, data: &[u8], resp_len: usize,
    ctrlq: &mut virtio::VirtioSplitQueue, waits: &CompletionWaits<'_>,
) -> bool {
    if data.len() > MAX_PAYLOAD_BYTES || resp_len == 0 || resp_len > MAX_RESP_BYTES { return false; }
    // SAFETY: the caller's exclusive frame covers 0..0x1000; every slice below
    // stays inside its own area of the layout documented above.
    let hdr_len = unsafe {
        for k in 0..HEADER_BYTES { core::ptr::write_volatile(buf_va.add(k), 0); }
        for k in 0..MAX_RESP_BYTES { core::ptr::write_volatile(buf_va.add(RESP_OFF as usize + k), 0); }
        if !data.is_empty() {
            core::ptr::copy_nonoverlapping(data.as_ptr(), buf_va.add(DATA_OFF), data.len());
        }
        encode(core::slice::from_raw_parts_mut(buf_va, HEADER_BYTES))
    };
    if hdr_len == 0 || hdr_len > HEADER_BYTES { return false; }
    let header = virtio::SplitQueueSeg { dma: buf_dma, len: hdr_len as u32, device_writes: false };
    let payload = virtio::SplitQueueSeg { dma: buf_dma + DATA_OFF as u64, len: data.len() as u32, device_writes: false };
    let reply = virtio::SplitQueueSeg { dma: buf_dma + RESP_OFF, len: resp_len as u32, device_writes: true };
    // SAFETY: forwarded caller contract; the descriptors name only this frame.
    unsafe {
        if data.is_empty() { submit_raw_segments_wait(&[header, reply], ctrlq, waits) }
        else { submit_raw_segments_wait(&[header, payload, reply], ctrlq, waits) }
    }
}

/// Reply bytes of the command that just retired. # C: O(1)
pub(super) fn response<'a>(buf_va: *mut u8, resp_len: usize) -> &'a [u8] {
    // SAFETY: called after `submit_wait` observed the used entry with acquire
    // ordering; the reply area lies inside the worker-owned frame.
    unsafe { core::slice::from_raw_parts(buf_va.add(RESP_OFF as usize), resp_len.min(MAX_RESP_BYTES)) }
}
