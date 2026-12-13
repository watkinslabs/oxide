//! Hold writable page references across GDI calls. The original user VA
//! is metadata only. Drawing uses a kernel alias of the pinned frames.
use core::ops::{Deref, DerefMut};
use super::{GdiError, Vec, MAX_BITMAP_BYTES};
use alloc::sync::Arc;
use hal::{PageFlags, UserVirtAddr};

const PAGE: u64 = hal::PAGE_SIZE_BYTES;

pub struct CallerPixels {
    user: u64,
    len: usize,
    pages: Vec<u64>,
    alias: Option<u64>,
    mm: Arc<vmm::AddressSpace>,
}

impl CallerPixels {
    /// Resolve writable pages (including COW) before entering the GDI lock.
    /// A partial acquisition is released by Drop. # C: O(pages + faults)
    pub fn pin(user: u64, len: usize) -> Result<Self,GdiError> {
        let invalid = GdiError::InvalidDimensions;
        if user == 0 || len == 0 || len > MAX_BITMAP_BYTES as usize { return Err(invalid); }
        let end = user.checked_add(len as u64 - 1).ok_or(invalid)?;
        UserVirtAddr::new(end).ok_or(invalid)?;
        let first = user & !(PAGE - 1);
        let count = ((end - first) / PAGE + 1) as usize;
        let cur = sched::live::current().ok_or(invalid)?;
        // SAFETY: the current task owns this mm slot. Clone before any fault can sleep.
        let mm = unsafe { cur.mm_ref() }.cloned().ok_or(invalid)?;
        let mut owner = Self { user, len, pages: Vec::new(), alias: None, mm };
        owner.pages.try_reserve_exact(count).map_err(|_| GdiError::HandleLimit)?;
        for i in 0..count {
            let va = UserVirtAddr::new(first + i as u64 * PAGE).ok_or(invalid)?;
            let pa = pmm::user_as::pin_writable_user_page(&owner.mm,va).map_err(|_| invalid)?;
            owner.pages.push(pa);
            owner.mm.charge_pinned(1);
        }
        if owner.pages.windows(2).any(|pair| pair[1] != pair[0] + PAGE) {
            // SAFETY: the pinned base pages stay live through unmap in Drop.
            owner.alias = Some(unsafe { mmio_map::map_page_list(&owner.pages,PageFlags::READ | PageFlags::WRITE) });
        }
        Ok(owner)
    }

    /// # C: O(1)
    pub fn address(&self) -> u64 { self.user }

    fn base(&self) -> *mut u8 {
        let base = self.alias.unwrap_or_else(|| self.pages[0] + pmm::user_as::hhdm_offset());
        (base + (self.user & (PAGE - 1))) as *mut u8
    }
}

impl Deref for CallerPixels {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: the pinned alias covers offset + len bytes until this owner drops.
        unsafe { core::slice::from_raw_parts(self.base(),self.len) }
    }
}

impl DerefMut for CallerPixels {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: the bitmap owns the writable pin and GDI serializes drawing as for SectionBits.
        unsafe { core::slice::from_raw_parts_mut(self.base(),self.len) }
    }
}

impl Drop for CallerPixels {
    fn drop(&mut self) {
        let count = self.pages.len() as u64;
        if let Some(base) = self.alias.take() {
            // SAFETY: this owner holds the unique kernel alias. No GDI access survives its drop.
            unsafe { mmio_map::unmap_pages(base,count); }
        }
        for &pa in &self.pages {
            // SAFETY: each successful writable pin owns exactly one non-PTE reference.
            unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(pa); }
        }
        if count != 0 { self.mm.release_pinned(count); }
    }
}
