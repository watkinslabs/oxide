//! Hosted tests have no PMM: runs are distinct page-aligned addresses that
//! no code dereferences; a released run is recorded so a test can observe
//! when its owner gave it back.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use sync::{Spinlock, TaskList as HostedLockClass};

use super::super::math::DUMB_PAGE_SIZE;

static NEXT_PA: AtomicU64 = AtomicU64::new(0x4000_0000);
static RELEASED: Spinlock<Vec<u64>, HostedLockClass> = Spinlock::new(Vec::new());

/// Fresh address range of `2^order` pages. # C: O(1)
pub(crate) fn alloc_object_pages(order: u8) -> Option<u64> {
    Some(NEXT_PA.fetch_add(DUMB_PAGE_SIZE << order, Ordering::AcqRel))
}

/// Record the returned run. # C: O(1)
pub(crate) fn free_buf_pages(pa: u64, _order: u8) {
    if pa != 0 { RELEASED.lock().push(pa); }
}

/// Whether the run at `pa` has been returned. # C: O(released)
pub fn hosted_released(pa: u64) -> bool { RELEASED.lock().contains(&pa) }
