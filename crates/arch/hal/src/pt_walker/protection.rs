//! Explicit-root permission updates. A non-present ancestor skips its entire
//! extent. A present block is changed once, preserving its mapping granule.
use core::sync::atomic::{AtomicU64, Ordering};
use super::{level_span_bytes, PtWalker, L0_SHIFT, L1_SHIFT, L2_SHIFT, L3_SHIFT, TABLE_IDX_MASK};

pub struct ProtectionLeaf {
    pub next_va: u64,
    pub old: Option<u64>,
    pub changed: bool,
    pub partial: bool,
}

/// Preserve the descriptor's non-permission fields, including hardware-updated
/// access/dirty state and cache attributes. A monitored leaf remains write-protected.
pub(super) fn modified<W: PtWalker>(old: u64, flags: crate::PageFlags) -> u64 {
    let perm = W::pack_4k_leaf(0, flags);
    let perm = if W::leaf_is_uffd_wp(old) { W::leaf_wrprotect(perm) } else { perm };
    (old & !W::PROTECTION_MASK) | (perm & W::PROTECTION_MASK)
}

/// Follow the target root to the first absent descriptor or present page/block.
/// An existing write barrier requires the caller to prove that a write fault
/// would grant write access. A monitor barrier always takes precedence.
/// # SAFETY: caller holds this live root's page-table lock, HHDM covers its
/// tables, and requested subranges of block mappings are block-aligned.
/// # C: O(page-table depth + hardware access-bit races)
pub unsafe fn protect_leaf_at_root<W: PtWalker>(root: u64, va: u64, end: u64, hhdm: u64,
    flags: crate::PageFlags, writable: impl Fn(u64, u8) -> bool) -> ProtectionLeaf {
    let mut table = root;
    for (level, shift) in [L0_SHIFT, L1_SHIFT, L2_SHIFT, L3_SHIFT].into_iter().enumerate() {
        let span = level_span_bytes(level as u8);
        let base = va & !(span - 1);
        let next_va = end.min(base + span);
        let offset = ((va >> shift) & TABLE_IDX_MASK) as usize;
        // SAFETY: aligned 64-bit slot in the table pinned by the caller.
        let slot = unsafe { &*((hhdm.wrapping_add(table) as *const AtomicU64).add(offset)) };
        let mut old = slot.load(Ordering::Acquire);
        if !W::is_valid(old) { return ProtectionLeaf { next_va, old: None, changed: false, partial: false }; }
        if level != 3 && !W::is_huge_or_block(old) { table = old & W::PHYS_MASK; continue; }
        if level == 0 || va != base || next_va - va != span {
            return ProtectionLeaf { next_va, old: Some(old), changed: false, partial: true };
        }
        loop {
            let mut next = modified::<W>(old, flags);
            if W::leaf_wrprotect(old) == old && W::leaf_wrprotect(next) != next && !writable(old, level as u8) {
                next = W::leaf_wrprotect(next);
            }
            if next == old { return ProtectionLeaf { next_va, old: Some(old), changed: false, partial: false }; }
            match slot.compare_exchange_weak(old, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return ProtectionLeaf { next_va, old: Some(old), changed: true, partial: false },
                Err(actual) => old = actual,
            }
        }
    }
    unreachable!()
}
