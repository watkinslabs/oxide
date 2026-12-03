//! Capset discovery at probe: count from device config, then one
//! GET_CAPSET_INFO and one GET_CAPSET per advertised index.

use alloc::vec::Vec;

use super::probe::{submit_raw_wait, CompletionWaits, RESP_OFF};

/// Read the device-config capset count and synchronously discover every
/// advertised descriptor before publishing the DRM device. The count and
/// response sizes are host-controlled and bounded; an out-of-range capset id
/// discards the table (the device stays usable for 2D). `None` only for a
/// transport failure.
pub(super) fn fetch_capsets(
    device_cfg_va: u64, hhdm: u64, bdf: pci::Bdf, cmd_buf_va: *mut u8, cmd_buf_dma: u64,
    ctrlq: &mut virtio::VirtioSplitQueue, waits: &CompletionWaits<'_>,
) -> Option<Vec<crate::VirtioGpuCapsetInfo>> {
    const NUM_CAPSETS_OFF: usize = 12;
    const MAX_CAPSETS: u32 = 64;
    if device_cfg_va == 0 { return None; }
    // SAFETY: the transport publishes a device-config MMIO mapping covering
    // the virtio-gpu config structure; offset 12 is its num_capsets field.
    let count = unsafe { core::ptr::read_volatile((device_cfg_va + NUM_CAPSETS_OFF as u64) as *const u32) };
    if count > MAX_CAPSETS { return None; }
    let mut capsets = Vec::with_capacity(count as usize);
    for index in 0..count {
        // SAFETY: this probe exclusively owns the command frame and no prior
        // descriptor remains in flight after submit_raw_wait returns.
        unsafe {
            for k in 0..0x40usize { core::ptr::write_volatile(cmd_buf_va.add(k), 0); }
            for k in 0..0x40usize { core::ptr::write_volatile(cmd_buf_va.add(RESP_OFF as usize + k), 0); }
            let request = core::slice::from_raw_parts_mut(cmd_buf_va, 32);
            if crate::encode_get_capset_info(request, index) != 32 { return None; }
        }
        // SAFETY: request and response occupy disjoint regions of the owned
        // 4 KiB frame and the queue completion wait establishes device-write
        // ordering before the response is parsed.
        if unsafe { !submit_raw_wait(cmd_buf_dma, 32, 40, ctrlq, waits) } { return None; }
        // SAFETY: the completed descriptor wrote exactly the bounded response
        // region named above; no other producer can mutate this probe frame.
        let response = unsafe { core::slice::from_raw_parts(cmd_buf_va.add(RESP_OFF as usize), 40) };
        let info = crate::parse_capset_info(response).ok()?;
        // An id outside the specification discards the whole capset table
        // but keeps the device, as the reference driver does.
        if !crate::capset_id_valid(info.capset_id) { return Some(Vec::new()); }
        let mut capset: crate::VirtioGpuCapsetInfo = info.into();
        let response_bytes = 24usize.checked_add(capset.max_size as usize)?;
        if response_bytes > (1usize << 20) { return None; }
        let total_bytes = (RESP_OFF as usize).checked_add(response_bytes)?;
        let pages = total_bytes.checked_add(hal::PAGE_SIZE_BYTES as usize - 1)? / hal::PAGE_SIZE_BYTES as usize;
        let mut order = 0u8;
        let mut capacity = 1usize;
        while capacity < pages { capacity = capacity.checked_mul(2)?; order = order.checked_add(1)?; }
        let mut blob_buf = super::ProbeCommandBuffer::alloc_order(hhdm, bdf, pmm::Order(order))?;
        unsafe {
            for k in 0..32usize { core::ptr::write_volatile(blob_buf.va.add(k), 0); }
            for k in 0..response_bytes { core::ptr::write_volatile(blob_buf.va.add(RESP_OFF as usize + k), 0); }
            let request = core::slice::from_raw_parts_mut(blob_buf.va, 32);
            if crate::encode_get_capset(request, capset.id, capset.max_version) != 32 { return None; }
        }
        if unsafe { !submit_raw_wait(blob_buf.dma, 32, response_bytes, ctrlq, waits) } {
            blob_buf.disarm();
            return None;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let response = unsafe { core::slice::from_raw_parts(blob_buf.va.add(RESP_OFF as usize), response_bytes) };
        capset.blob = crate::parse_capset(response, capset.id).ok()?;
        capsets.push(capset);
    }
    Some(capsets)
}
