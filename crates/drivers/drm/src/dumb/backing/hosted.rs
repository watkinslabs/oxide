//! Hosted tests have no PMM: runs are distinct page-aligned addresses that
//! no code dereferences, and freeing them is a no-op.

use core::sync::atomic::{AtomicU64, Ordering};

use super::super::math::DUMB_PAGE_SIZE;

static NEXT_PA: AtomicU64 = AtomicU64::new(0x4000_0000);

/// Fresh address range of `2^order` pages. # C: O(1)
pub(crate) fn alloc_object_pages(order: u8) -> Option<u64> {
    Some(NEXT_PA.fetch_add(DUMB_PAGE_SIZE << order, Ordering::AcqRel))
}

pub(crate) fn free_buf_pages(_pa: u64, _order: u8) {}
