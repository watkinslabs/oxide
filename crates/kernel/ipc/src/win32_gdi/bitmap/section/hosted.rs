//! Heap-backed section runs for hosted tests; page addresses are host addresses.
use alloc::alloc::{alloc_zeroed, dealloc, Layout};
use alloc::sync::Arc;
use alloc::vec::Vec;

const PAGE: usize = super::SECTION_PAGE_BYTES;

/// One zeroed allocation of `2^order` pages; `pages` lists the first ones.
pub struct Frames { base: *mut u8, layout: Layout, pages: Arc<[u64]> }

// SAFETY: Frames exclusively owns its allocation; the raw base pointer is never shared outside the owning SectionBits borrow rules.
unsafe impl Send for Frames {}
// SAFETY: shared access only yields `&[u8]` through SectionBits::deref, which is read-only.
unsafe impl Sync for Frames {}

impl Frames {
    /// # C: O(2^order)
    pub fn alloc(pages: usize, order: u8) -> Option<Self> {
        let layout = Layout::from_size_align(PAGE.checked_shl(u32::from(order))?, PAGE).ok()?;
        let mut list = Vec::new();
        list.try_reserve_exact(pages).ok()?;
        // SAFETY: layout has a non-zero size because PAGE is non-zero.
        let base = unsafe { alloc_zeroed(layout) };
        if base.is_null() { return None; }
        for index in 0..pages { list.push(base as u64 + (index * PAGE) as u64); }
        Some(Self { base, layout, pages: Arc::from(list) })
    }
    /// # C: O(1)
    pub fn pages(&self) -> Arc<[u64]> { Arc::clone(&self.pages) }
    /// # C: O(1)
    pub fn base(&self) -> *mut u8 { self.base }
}

impl Drop for Frames {
    fn drop(&mut self) {
        // SAFETY: base came from alloc_zeroed with this exact layout and is freed once, here.
        unsafe { dealloc(self.base, self.layout); }
    }
}
