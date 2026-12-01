use super::{AddressSpace, Arc, KResult, Spinlock, Vec, Weak};
use alloc::collections::BTreeMap;
use sync::KMalloc;

/// Canonical ownership directory for every live user `mm_struct` analogue.
///
/// The VMM owns address-space lifetime, so cross-mm operations such as
/// swapoff must enumerate this directory instead of sampling scheduler tasks:
/// tasks may be concurrently executing, exiting, or publishing a fork child.
/// Entries are weak to avoid extending an mm's lifetime solely for discovery.
static LIVE_ADDRESS_SPACES: Spinlock<BTreeMap<u64, Weak<AddressSpace>>, KMalloc> =
    Spinlock::new(BTreeMap::new());

/// Register one production user address space after its `Arc` exists.
/// Hosted VMA-only tests use root `0`, which never has page tables or swap
/// PTEs and therefore must not share one directory key.
pub(super) fn register_live_address_space(root_pa: u64, as_: Weak<AddressSpace>) {
    if root_pa != 0 { LIVE_ADDRESS_SPACES.lock().insert(root_pa, as_); }
}

/// Remove an address space before its page tables can be torn down.
pub(super) fn unregister_live_address_space(root_pa: u64) {
    if root_pa != 0 { LIVE_ADDRESS_SPACES.lock().remove(&root_pa); }
}

/// Pin a point-in-time snapshot of every live production address space.
///
/// Callers must still revalidate individual leaves under each mm's page-table
/// lock: a snapshot intentionally permits normal fork, exit, and fault races.
/// # C: O(number of live address spaces)
pub fn live_address_spaces() -> KResult<Vec<Arc<AddressSpace>>> {
    let mut live = Vec::new();
    let mut directory = LIVE_ADDRESS_SPACES.lock();
    live.try_reserve(directory.len()).map_err(|_| crate::Error::NoMem)?;
    for weak in directory.values() {
        if let Some(as_) = weak.upgrade() { live.push(as_); }
    }
    directory.retain(|_, weak| weak.strong_count() != 0);
    Ok(live)
}

#[cfg(test)]
mod live_registry_tests {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering};

    /// Hosted address spaces normally use root zero; reserve unique nonzero
    /// synthetic roots solely to exercise the production ownership directory.
    static NEXT_TEST_ROOT: AtomicU64 = AtomicU64::new(hal::PAGE_SIZE_BYTES);

    #[test]
    fn live_address_space_directory_pins_and_unregisters_mm() {
        let root = NEXT_TEST_ROOT.fetch_add(hal::PAGE_SIZE_BYTES, Ordering::Relaxed);
        let as_ = AddressSpace::new(root).expect("construct live address space");
        assert!(live_address_spaces().expect("snapshot live mms")
            .iter().any(|known| Arc::ptr_eq(known, &as_)));
        drop(as_);
        assert!(!live_address_spaces().expect("snapshot after drop")
            .iter().any(|known| known.root_pa() == root));
    }

    #[test]
    fn forked_address_space_joins_live_directory() {
        let parent_root = NEXT_TEST_ROOT.fetch_add(hal::PAGE_SIZE_BYTES, Ordering::Relaxed);
        let child_root = NEXT_TEST_ROOT.fetch_add(hal::PAGE_SIZE_BYTES, Ordering::Relaxed);
        let parent = AddressSpace::new(parent_root).expect("construct parent address space");
        let child = parent.fork(child_root).expect("fork address space");
        assert!(live_address_spaces().expect("snapshot live mms")
            .iter().any(|known| Arc::ptr_eq(known, &child)));
    }
}
