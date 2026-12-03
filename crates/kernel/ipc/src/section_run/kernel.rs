//! Section runs from the frame allocator, reached through the direct map.
use alloc::sync::Arc;
use alloc::vec::Vec;

const PAGE: u64 = hal::PAGE_SIZE_BYTES;

/// One object-owned contiguous run; `pages` lists the pages a mapping uses.
pub struct Frames { pa: u64, order: u8, pages: Arc<[u64]> }

impl Frames {
    /// Allocate and zero a run of `2^order` pages, publishing the first
    /// `pages` of them. # C: O(2^order)
    pub fn alloc(pages: usize, order: u8) -> Option<Self> {
        let mut list = Vec::new();
        list.try_reserve_exact(pages).ok()?;
        let pa = pmm::setup::alloc_contig_object(pmm::Order(order))?;
        for index in 0..pages as u64 { list.push(pa + index * PAGE); }
        let va = pa + pmm::user_as::hhdm_offset();
        // SAFETY: direct-map alias of the run alloc_contig_object just returned; nothing else can reach it before this returns.
        unsafe { core::ptr::write_bytes(va as *mut u8, 0, (PAGE << order) as usize); }
        Some(Self { pa, order, pages: Arc::from(list) })
    }
    /// # C: O(1)
    pub fn pages(&self) -> Arc<[u64]> { Arc::clone(&self.pages) }
    /// Direct-map address of the run's first byte. # C: O(1)
    pub fn base(&self) -> *mut u8 { (self.pa + pmm::user_as::hhdm_offset()) as *mut u8 }
}

impl Drop for Frames {
    /// Release the run's object reference on every page; pages a user mapping
    /// still installs keep that mapping's own reference. # C: O(2^order)
    fn drop(&mut self) { pmm::setup::free_contig_object(self.pa, pmm::Order(self.order)); }
}
