// Request DMA buffers as per-queue request storage (`block::RequestPool`):
// a request takes a retired buffer or maps a fresh one; completion retires it
// to its queue and never releases it to the page allocator from the softirq.

use super::*;

/// One request's header/payload/status DMA allocation: the PMM run and the
/// address the device was given for it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Bounce {
    pub(crate) pa: u64,
    pub(crate) dma: u64,
}

/// Buffers a queue retains: one per descriptor head, the most requests the
/// queue can have posted at once. # C: O(1)
pub(crate) fn pool_cap(queue_size: u16) -> usize {
    (queue_size / MAX_REQUEST_DESCRIPTORS) as usize
}

impl BlkState {
    /// A request buffer for `q`: a retired one when the queue has one, else a
    /// fresh PMM run mapped for this device. # C: O(1) when reused
    /// # Ctx: process or softirq (deferred dispatch)
    pub(super) fn acquire_bounce(&self, q: &BlkQueue) -> Result<Bounce, BlockError> {
        if let Some(b) = q.lock().bounces.take() { return Ok(b); }
        let pa = pmm::setup::alloc_contig(pmm::Order(BOUNCE_ORDER)).ok_or(BlockError::Enomem)?;
        let Some(dma) = iommu::map_dma(self.bdf, pa, BOUNCE_BYTES) else {
            // SAFETY: mapping failed before a descriptor could name this run.
            unsafe { pmm::setup::free_contig(pa, pmm::Order(BOUNCE_ORDER)); }
            return Err(BlockError::Enomem);
        };
        Ok(Bounce { pa, dma })
    }

    /// Return a buffer no descriptor names any more to `q`'s pool.
    /// # Lk: takes `q.inflight`; caller must not hold it. # C: O(1)
    pub(super) fn retire_bounce(&self, q: &BlkQueue, b: Bounce) {
        let over = q.lock().bounces.put(b, pool_cap(q.res.size));
        if let Some(b) = over { self.release_bounce(b); }
    }

    /// Unmap `b` and give its run back to the PMM. A failed unmap leaves the
    /// run allocated: the device may still reach it. # C: O(MAX_ORDER)
    pub(super) fn release_bounce(&self, b: Bounce) {
        if !iommu::unmap_dma(self.bdf, b.dma, BOUNCE_BYTES) { return; }
        // SAFETY: no descriptor names `b` (its request completed, was never
        // posted, or was cancelled after a confirmed reset) and its mapping is
        // retired above, so neither a CPU nor the device can reach the run.
        unsafe { pmm::setup::free_contig(b.pa, pmm::Order(BOUNCE_ORDER)); }
    }

    /// Release every buffer `q` retains. # C: O(pool)
    pub(super) fn release_pool(&self, q: &BlkQueue) {
        let spare = q.lock().bounces.take_all();
        for b in spare { self.release_bounce(b); }
    }
}
