//! mlock page transition over an explicit address space: the present-page
//! half of an mlock-family VMA flag change. Each page's lock state follows its
//! own VMA's `VM_LOCKED` bit as read by `leaf`, never the caller's direction,
//! so lock and unlock share one walk and any mm — the caller's or another
//! process's — is served through its own page tables. Pages faulted in later
//! are marked by the fault and swap-in paths (`user_as`), not here.

const PAGE: u64 = hal::PAGE_SIZE_BYTES;

/// Walk `[start, end)` page by page. `stable_leaf(va, apply)` resolves the
/// frame mapped at `va` in the target mm while holding that mm's mapping and
/// PTE locks, and calls `apply(pa, vma_locked)` under them (Linux transitions
/// a folio under its PTE lock so it cannot be freed and reused mid-walk);
/// it returns false when nothing is present. `set(pa, locked)` is the LRU
/// transition. Returns the number of present frames transitioned.
/// # C: O((end-start)/PAGE)
pub fn mlock_pages_range(start: u64, end: u64,
                         mut stable_leaf: impl FnMut(u64, &mut dyn FnMut(u64, bool)) -> bool,
                         mut set: impl FnMut(u64, bool)) -> usize {
    let mut va = start & !(PAGE - 1);
    let mut moved = 0;
    while va < end {
        if stable_leaf(va, &mut |pa, locked| set(pa & !(PAGE - 1), locked)) { moved += 1; }
        let Some(next) = va.checked_add(PAGE) else { break };
        va = next;
    }
    moved
}

#[cfg(test)]
#[path = "mlock_pages/tests.rs"]
mod tests;
