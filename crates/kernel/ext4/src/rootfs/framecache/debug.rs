// Feature-gated page-fill diagnostics. Kept separate from the frame-store
// state machine so debug observability remains available without growing it.

/// Cheap checksum over one page's HHDM frame mirror. # C: O(PAGE_SIZE)
#[cfg(feature = "debug-fillverify")]
pub(super) fn page_sum(base: *const u8) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    // SAFETY: caller supplies a live frame mirror; the loop is exactly PAGE_SIZE.
    unsafe {
        let words = base as *const u64;
        for i in 0..(hal::PAGE_SIZE_BYTES as usize / core::mem::size_of::<u64>()) {
            h ^= core::ptr::read_volatile(words.add(i));
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    h
}
