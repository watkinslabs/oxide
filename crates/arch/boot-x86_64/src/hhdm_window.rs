// Usable-RAM clip to the trampoline's direct-map extent (`20§2.2`). Pure.

/// Bytes of `[base, base+len)` that lie below `limit`; RAM past the direct
/// map is withheld from the PMM, which derefs every usable frame through it.
/// # C: O(1)
pub fn usable_len(base: u64, len: u64, limit: u64) -> u64 {
    if limit == 0 || base >= limit { return if limit == 0 { len } else { 0 }; }
    len.min(limit - base)
}
