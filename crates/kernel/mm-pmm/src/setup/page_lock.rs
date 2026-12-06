//! PMM page-lock slow path.
//!
//! A page lock is an atomic flag on `PageMeta`, but it is not a spin lock:
//! a contended process-context acquisition parks on a bounded hash table and
//! retries after the matching unlock makes the bit visible.

use sched::live::{wait_event_uninterruptible_prepare, WaitList};

use super::metadata::page_meta;

const PAGE_WAIT_TABLE_BITS: usize = 8;
const PAGE_WAIT_TABLE_SIZE: usize = 1 << PAGE_WAIT_TABLE_BITS;
const PAGE_WAIT_TABLE_MASK: usize = PAGE_WAIT_TABLE_SIZE - 1;
// `hash_ptr(folio, PAGE_WAIT_TABLE_BITS)` in Linux uses the 64-bit golden
// ratio multiplier and its high bits.  PFN is our stable page identity, so
// hash it the same way rather than concentrating adjacent pages by masking
// their low PFN bits.
const GOLDEN_RATIO_64: u64 = 0x61C8_8646_80B5_83EB;

static PAGE_WAIT_TABLE: [WaitList; PAGE_WAIT_TABLE_SIZE] =
    [const { WaitList::new() }; PAGE_WAIT_TABLE_SIZE];

fn pfn(pa: u64) -> hal::Pfn { hal::Pfn(pa / hal::PAGE_SIZE_BYTES) }

fn wait_bucket(pfn: hal::Pfn) -> &'static WaitList {
    let index = pfn.0.wrapping_mul(GOLDEN_RATIO_64) >> (64 - PAGE_WAIT_TABLE_BITS);
    &PAGE_WAIT_TABLE[index as usize & PAGE_WAIT_TABLE_MASK]
}

fn try_lock(page: &crate::PageMeta) -> bool {
    let locked = page.try_lock();
    #[cfg(feature = "debug-watchdog")]
    if locked { page.note_lock_owner(sched::live::current().map(|task| task.tid).unwrap_or(0)); }
    locked
}

fn wait_for_lock_with(wait: &WaitList, page: &crate::PageMeta,
                      mut acquire: impl FnMut() -> bool) -> bool {
    if acquire() { return true; }
    // SAFETY: every caller is process context and has dropped all locks that
    // can be needed by the page-lock holder before entering this slow path.
    unsafe { wait_event_uninterruptible_prepare(wait,
        || page.set_waiters(),
        || acquire()); }
    true
}

fn wait_for_lock(wait: &WaitList, page: &crate::PageMeta) -> bool {
    wait_for_lock_with(wait, page, || try_lock(page))
}

fn lock_page_with<'a>(meta: &'a crate::PageMetaArr, pfn: hal::Pfn,
                      mut resolve: impl FnMut(&'a crate::PageMetaArr, hal::Pfn) -> Option<&'a crate::PageMeta>) -> bool {
    let Some(page) = resolve(meta, pfn) else { return false; };
    wait_for_lock(wait_bucket(pfn), page)
}

fn lock_file_cache_page_with<'a>(meta: &'a crate::PageMetaArr, pfn: hal::Pfn,
    mut resolve: impl FnMut(&'a crate::PageMetaArr, hal::Pfn) -> Option<&'a crate::PageMeta>)
    -> Option<bool>
{
    let page = resolve(meta, pfn)?;
    wait_for_lock(wait_bucket(pfn), page);
    Some(page.file_cache_published())
}

/// Try to acquire a PMM-managed page's migration/I/O lock. A missing metadata
/// slot is not a managed page and therefore cannot participate in migration.
/// # C: O(1)
pub fn try_lock_page(pa: u64) -> bool {
    let pfn = pfn(pa); let Some(page) = page_meta().and_then(|meta| meta.get(pfn)) else { return false; };
    try_lock(page)
}

/// Acquire a PMM page lock, sleeping rather than spinning if it is contended.
/// The caller must be in process context and must not hold a lock required by
/// the current page-lock owner.
/// # Ctx: process
/// # Sleeps: yes
/// # C: O(1) uncontended; O(N wakeups) contended
pub fn lock_page(pa: u64) -> bool {
    let pfn = pfn(pa);
    let Some(meta) = page_meta() else { return false; };
    lock_page_with(meta, pfn, crate::PageMetaArr::get)
}

/// Lock a pinned file-cache page and report whether its resident-index entry
/// remained continuously published since the caller's lookup. `None` means
/// the PA has no managed metadata; `Some(false)` still returns with the page
/// lock held so the caller can retire its pin and retry after unlocking.
/// Resolving and validating the PageMeta share one lookup. # C: O(1)
pub fn lock_file_cache_page(pa: u64) -> Option<bool> {
    let pfn = pfn(pa);
    let meta = page_meta()?;
    lock_file_cache_page_with(meta, pfn, crate::PageMetaArr::get)
}

#[cold]
#[inline(never)]
fn wake_waiters(page: &crate::PageMeta, pfn: hal::Pfn) {
    let wait = wait_bucket(pfn);
    wait.wake_all();
    if !wait.has_waiters() { page.clear_waiters(); }
}

fn unlock(page: &crate::PageMeta, pfn: hal::Pfn) -> bool {
    #[cfg(feature = "debug-watchdog")]
    page.clear_lock_owner();
    let unlocked = page.unlock();
    if unlocked && page.has_waiters() { wake_waiters(page, pfn); }
    unlocked
}

/// Release a PMM page lock and wake contending page-lock waiters.
/// # Ctx: process
/// # C: O(N bucket waiters)
pub fn unlock_page(pa: u64) -> bool {
    let pfn = pfn(pa); let Some(page) = page_meta().and_then(|meta| meta.get(pfn)) else { return false; };
    unlock(page, pfn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use core::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn contended_acquire_uses_the_shared_wait_loop() {
        let wait = WaitList::new();
        let page = alloc::boxed::Box::leak(alloc::boxed::Box::new(crate::PageMeta::new()));
        let tries = AtomicU32::new(0);
        assert!(wait_for_lock_with(&wait, page, || tries.fetch_add(1, Ordering::Relaxed) != 0));
        assert_eq!(tries.load(Ordering::Relaxed), 2);
        assert!(page.has_waiters());
    }

    #[test]
    fn page_lock_table_is_bounded_and_stable() {
        assert_eq!(wait_bucket(hal::Pfn(7)) as *const _, wait_bucket(hal::Pfn(7)) as *const _);
        assert!(PAGE_WAIT_TABLE_SIZE.is_power_of_two());
        assert!((wait_bucket(hal::Pfn(7)) as *const _ as usize)
            >= (PAGE_WAIT_TABLE.as_ptr() as usize));
    }

    #[test]
    fn uncontended_blocking_lock_resolves_metadata_once() {
        let page = alloc::boxed::Box::leak(alloc::boxed::Box::new(crate::PageMeta::new()));
        let meta = crate::PageMetaArr::new(7, core::slice::from_ref(page));
        let lookups = Cell::new(0);
        assert!(lock_page_with(&meta, hal::Pfn(7), |meta, pfn| {
            lookups.set(lookups.get() + 1); meta.get(pfn)
        }));
        assert_eq!(lookups.get(), 1);
        assert!(page.unlock());
    }

    #[test]
    fn cache_lock_and_publication_check_resolve_metadata_once() {
        let page = alloc::boxed::Box::leak(alloc::boxed::Box::new(crate::PageMeta::new()));
        let meta = crate::PageMetaArr::new(7, core::slice::from_ref(page));
        let lookups = Cell::new(0);
        page.flags.fetch_or(crate::PageFlags::FILE_CACHE_PUBLISHED.bits(), Ordering::Release);
        assert_eq!(lock_file_cache_page_with(&meta, hal::Pfn(7), |meta, pfn| {
            lookups.set(lookups.get() + 1); meta.get(pfn)
        }), Some(true));
        assert_eq!(lookups.get(), 1);
        assert!(page.unlock());
    }

    #[test]
    fn unlock_clears_the_page_lock_bit_before_waking() {
        let page = alloc::boxed::Box::leak(alloc::boxed::Box::new(crate::PageMeta::new()));
        assert!(page.try_lock()); page.set_waiters();
        assert!(unlock(page, hal::Pfn(0)));
        assert!(page.try_lock());
        assert!(!page.has_waiters());
    }
}
