// Request DMA buffer layout and descriptor-head geometry: where the header,
// status byte and payload sit in one request's buffer, the buddy order that
// holds it, and how a split ring is carved into per-request chains.

use super::*;

/// `virtio_blk_req` is a type/reserved/sector tuple (Virtio 1.2 §5.2.6).
pub(super) const VIRTIO_BLK_REQUEST_HEADER_BYTES: usize = 16;
/// The device-written in-header that follows the request header. One status
/// byte for every request type but zone append, which prefixes the sector its
/// data landed at; the status is the last byte either way.
pub(super) const VIRTIO_BLK_MAX_IN_HEADER_BYTES: usize =
    virtio::blk::zoned::ZONE_APPEND_IN_HEADER_BYTES;
pub(super) const HDR_OFF: usize = 0;
pub(super) const STATUS_OFF: usize = HDR_OFF + VIRTIO_BLK_REQUEST_HEADER_BYTES;
/// Start payload on its own PMM page so header/status metadata can never
/// overlap a device data transfer.
pub(super) const DATA_OFF: usize = hal::PAGE_SIZE_BYTES as usize;
pub(super) const BOUNCE_BYTES: usize = DATA_OFF + blk::BOUNCE_DATA_BYTES;

/// Publish one request's CPU-written bounce allocation to the device before a
/// descriptor names it.  The x86 DMA contract is coherent; ARM still needs
/// the explicit clean that Linux's dma_map_single() performs for a
/// non-coherent device.
#[inline]
pub(super) fn clean_bounce_for_device(h: u64, bounce_pa: u64) {
    virtio::dma::clean_to_device(h.wrapping_add(bounce_pa), BOUNCE_BYTES);
}

/// Publish the descriptor and driver areas after writing a chain and its
/// avail entry.  The device owns these frames once avail.idx is visible.
#[inline]
pub(super) fn clean_queue_submission(h: u64, q: &BlkQueue) {
    virtio::dma::clean_to_device(
        h.wrapping_add(q.res.desc_pa), hal::PAGE_SIZE_BYTES as usize,
    );
    virtio::dma::clean_to_device(
        h.wrapping_add(q.res.driver_pa), hal::PAGE_SIZE_BYTES as usize,
    );
}

/// Smallest PMM buddy order that contains `bytes`, derived instead of tied to
/// a specific 4 KiB-page machine or a handwritten allocation size.
const fn allocation_order_for_bytes(bytes: usize) -> u8 {
    let pages = (bytes + hal::PAGE_SIZE_BYTES as usize - 1) / hal::PAGE_SIZE_BYTES as usize;
    let mut order = 0u8;
    let mut covered = 1usize;
    while covered < pages {
        covered <<= 1;
        order += 1;
    }
    order
}

pub(super) const BOUNCE_ORDER: u8 = allocation_order_for_bytes(BOUNCE_BYTES);
/// A read/write chain consumes header, payload, and status descriptors.
pub(super) const MAX_REQUEST_DESCRIPTORS: u16 = 3;

/// Descriptor heads that can be independently owned by outstanding requests.
/// Each head reserves a contiguous maximum-size chain in the split ring.
pub(super) fn request_heads(queue_size: u16) -> Vec<u16> {
    let count = queue_size / MAX_REQUEST_DESCRIPTORS;
    (0..count).map(|slot| slot * MAX_REQUEST_DESCRIPTORS).collect()
}
