//! Owning handle to the guest page run behind a GEM object. Dropping it
//! returns the run; a device driver that named the run to its device keeps the
//! handle until the device can no longer reach it (host UNREF answered).

use super::backing::free_buf_pages;

/// The object's `2^order` contiguous guest pages at `pa`. # Lk: none
#[must_use = "dropping returns the pages; hold it until the device released them"]
pub struct GuestPages { pa: u64, order: u8 }

impl GuestPages {
    /// Take ownership of the run an object was created with. # C: O(1)
    pub(crate) fn new(pa: u64, order: u8) -> Option<Self> { (pa != 0).then_some(Self { pa, order }) }

    /// Hosted stand-in for a run a GEM object owns (tests of a releasing
    /// driver). # C: O(1)
    #[cfg(not(target_os = "oxide-kernel"))]
    pub fn hosted(pa: u64, order: u8) -> Option<Self> { Self::new(pa, order) }

    /// # C: O(1)
    pub fn pa(&self) -> u64 { self.pa }
}

impl Drop for GuestPages {
    fn drop(&mut self) { free_buf_pages(self.pa, self.order); }
}

impl core::fmt::Debug for GuestPages {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "GuestPages(pa={:#x} order={})", self.pa, self.order)
    }
}
