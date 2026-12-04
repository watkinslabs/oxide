//! Status/control page backing in the kernel: one zeroed PMM object frame.

pub(crate) struct Frame { pa: u64 }

impl Frame {
    /// # C: O(page)
    pub(crate) fn alloc() -> Option<Self> {
        let pa = pmm::setup::alloc_object_frame()?;
        if !pmm::setup::zero_frame(pa) {
            pmm::setup::release_object_frame(pa);
            return None;
        }
        Some(Self { pa })
    }

    /// # C: O(1)
    pub(crate) fn pa(&self) -> u64 { self.pa }

    /// # C: O(1)
    pub(crate) fn r64(&self, off: usize) -> u64 {
        let Some(p) = self.word(off, 8) else { return 0; };
        // SAFETY: `word` bounded the 8-byte read inside the PMM frame this
        // Frame owns until `release`; userspace may write it concurrently,
        // which a volatile u64 load tolerates.
        unsafe { core::ptr::read_volatile(p as *const u64) }
    }

    /// # C: O(1)
    pub(crate) fn w64(&self, off: usize, value: u64) {
        let Some(p) = self.word(off, 8) else { return; };
        // SAFETY: `word` bounded the 8-byte store inside the PMM frame this
        // Frame owns until `release`.
        unsafe { core::ptr::write_volatile(p as *mut u64, value); }
    }

    /// # C: O(1)
    pub(crate) fn w32(&self, off: usize, value: u32) {
        let Some(p) = self.word(off, 4) else { return; };
        // SAFETY: `word` bounded the 4-byte store inside the PMM frame this
        // Frame owns until `release`.
        unsafe { core::ptr::write_volatile(p as *mut u32, value); }
    }

    /// # C: O(1)
    pub(crate) fn release(self) { pmm::setup::release_object_frame(self.pa); }

    fn word(&self, off: usize, len: usize) -> Option<*mut u8> {
        if off % len != 0 || off + len > hal::PAGE_SIZE_BYTES as usize { return None; }
        // SAFETY: `frame_ptr` maps the owned frame; `off + len` stays inside it.
        pmm::setup::frame_ptr(self.pa).map(|p| unsafe { p.add(off) })
    }
}
