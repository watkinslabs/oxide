//! DMA command slots: one contiguous run, `count` equal slots, each owned by
//! at most one in-flight command.

/// Physical run behind a slot pool; returned only through `release`.
pub(super) struct SlotRun { pa: u64, order: pmm::Order, bdf: pci::Bdf }

/// A queue's command slots. `va`/`dma` are the kernel and device views.
pub(super) struct Slots {
    pub(super) va: u64,
    pub(super) dma: u64,
    pub(super) slot_bytes: usize,
    pub(super) count: usize,
    run: Option<SlotRun>,
}

impl Slots {
    /// Allocate and map `count` slots of `slot_bytes`. # Sleeps: y # C: O(1)
    pub(super) fn alloc(hhdm: u64, bdf: pci::Bdf, slot_bytes: usize, count: usize) -> Option<Self> {
        let bytes = slot_bytes.checked_mul(count)?;
        let pages = bytes.div_ceil(hal::PAGE_SIZE_BYTES as usize).max(1);
        let order = pmm::Order(pages.next_power_of_two().trailing_zeros() as u8);
        let map_bytes = (hal::PAGE_SIZE_BYTES as usize) << order.0;
        let pa = pmm::setup::alloc_contig(order)?;
        let Some(dma) = iommu::map_dma(bdf, pa, map_bytes) else {
            // SAFETY: the run was just allocated at `order` and no device
            // mapping names it.
            unsafe { pmm::setup::free_contig(pa, order); }
            return None;
        };
        Some(Self { va: hhdm.wrapping_add(pa), dma, slot_bytes, count, run: Some(SlotRun { pa, order, bdf }) })
    }

    /// Slots over caller-owned memory that is never freed (hosted tests).
    #[cfg(test)]
    pub(super) fn borrowed(va: u64, slot_bytes: usize, count: usize) -> Self {
        Self { va, dma: va, slot_bytes, count, run: None }
    }

    /// Kernel pointer to slot `i`. # C: O(1)
    pub(super) fn slot_va(&self, i: usize) -> *mut u8 { self.va.wrapping_add((i * self.slot_bytes) as u64) as *mut u8 }

    /// Device address of slot `i`. # C: O(1)
    pub(super) fn slot_dma(&self, i: usize) -> u64 { self.dma + (i * self.slot_bytes) as u64 }

    /// Return the run. Only once no descriptor can name a slot: every
    /// command answered, or the device reset. # C: O(1)
    pub(super) fn release(self) {
        let Some(run) = self.run else { return };
        let map_bytes = (hal::PAGE_SIZE_BYTES as usize) << run.order.0;
        if !iommu::unmap_dma(run.bdf, self.dma, map_bytes) { return; }
        // SAFETY: caller proved the device can no longer reach the run and
        // its mapping is gone; same order it was allocated at.
        unsafe { pmm::setup::free_contig(run.pa, run.order); }
    }
}
