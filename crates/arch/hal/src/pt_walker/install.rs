// Leaf installation through a caller-held page-table lock with a spare table.

use super::{map_at_level_with_root, take_leaf_if, PtWalker, WalkErr};

/// Install `leaf` at `leaf_level` for `va` in `root_pa`, replacing a different
/// present leaf. A missing intermediate table consumes `spare`; with no spare
/// left the walk returns `AllocFailed` with the tree unchanged at that level,
/// so `table_frames::with_spare` allocates outside the lock and retries. An
/// entry another CPU populated while the spare was being allocated is reused
/// and the spare is returned unused. Returns the displaced leaf, if any.
///
/// # SAFETY
/// The caller holds the lock serializing table population of `root_pa` for
/// `va` (the kernel page-table lock for the shared kernel half), `root_pa` is
/// live, and `hhdm_offset` covers its tables.
/// # C: O(walk depth)
/// # Lk: caller holds the root's page-table lock
pub unsafe fn install_leaf_with_spare<W: PtWalker>(
    root_pa: u64, va: u64, leaf_level: u8, leaf: u64, hhdm_offset: u64, spare: &mut Option<u64>,
) -> Result<Option<u64>, WalkErr> {
    let mut take = || spare.take();
    // SAFETY: forwarded caller contract; population is serialized by the lock.
    match unsafe { map_at_level_with_root::<W, _>(root_pa, va, leaf_level, leaf, hhdm_offset, &mut take) } {
        Ok(()) => Ok(None),
        Err(WalkErr::AlreadyMapped) => {
            // SAFETY: same locked walk; the different present leaf is retired
            // and its raw value returned so the caller can release its frame.
            let old = unsafe { take_leaf_if::<W>(root_pa, va, hhdm_offset, |e, _| W::is_valid(e)) };
            // SAFETY: the slot is now empty; tables down to it already exist.
            unsafe { map_at_level_with_root::<W, _>(root_pa, va, leaf_level, leaf, hhdm_offset, &mut take)? };
            Ok(old.map(|(raw, _)| raw))
        }
        Err(e) => Err(e),
    }
}
