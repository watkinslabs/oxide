/// Hosted processes have no kernel-local IRQ state. # C: O(1)
#[inline]
pub unsafe fn save_disable() -> u64 { 0 }

/// Complete a hosted save/restore pair. # C: O(1)
#[inline]
pub unsafe fn restore(_flags: u64) {}
