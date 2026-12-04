//! Status/control page backing in hosted tests: a heap page whose address
//! stands in for the frame userspace would map.

use alloc::boxed::Box;

const PAGE_WORDS: usize = hal::PAGE_SIZE_BYTES as usize / 8;

pub(crate) struct Frame { page: Box<[u64; PAGE_WORDS]> }

impl Frame {
    /// # C: O(page)
    pub(crate) fn alloc() -> Option<Self> { Some(Self { page: Box::new([0; PAGE_WORDS]) }) }

    /// # C: O(1)
    pub(crate) fn pa(&self) -> u64 { self.page.as_ptr() as u64 }

    /// # C: O(1)
    pub(crate) fn r64(&self, off: usize) -> u64 {
        if off % 8 != 0 || off / 8 >= PAGE_WORDS { return 0; }
        // SAFETY: in-bounds aligned word of the owned page; a test may have
        // written it through the address `pa` returned.
        unsafe { core::ptr::read_volatile(self.page.as_ptr().add(off / 8)) }
    }

    /// # C: O(1)
    pub(crate) fn w64(&self, off: usize, value: u64) {
        if off % 8 != 0 || off / 8 >= PAGE_WORDS { return; }
        // SAFETY: in-bounds aligned word of the owned heap page; the test
        // reads it only through the published address.
        unsafe { core::ptr::write_volatile(self.page.as_ptr().add(off / 8) as *mut u64, value); }
    }

    /// # C: O(1)
    pub(crate) fn w32(&self, off: usize, value: u32) {
        if off % 4 != 0 || off + 4 > PAGE_WORDS * 8 { return; }
        // SAFETY: in-bounds aligned u32 of the owned heap page.
        unsafe { core::ptr::write_volatile((self.page.as_ptr() as *mut u8).add(off) as *mut u32, value); }
    }

    /// # C: O(1)
    pub(crate) fn release(self) {}
}
