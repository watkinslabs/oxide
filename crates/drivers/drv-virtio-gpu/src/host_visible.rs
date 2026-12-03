// Host-visible region of one virtio-gpu device: the shared-memory window the
// host maps blobs into, and the range allocator that places each blob in it.

use alloc::vec::Vec;

use sync::{Spinlock, TaskList as HostVisibleLockClass};

/// Page-granular placement inside the window; offsets are window-relative.
#[derive(Debug, Default)]
pub struct HostVisibleMm {
    size: u64,
    /// Allocated `(offset, len)` ranges, sorted by offset.
    used: Vec<(u64, u64)>,
}

impl HostVisibleMm {
    /// # C: O(1)
    pub const fn new(size: u64) -> Self { Self { size, used: Vec::new() } }

    /// Place `len` bytes (page multiple) at the lowest fitting offset.
    /// # C: O(ranges)
    pub fn alloc(&mut self, len: u64) -> Option<u64> {
        if len == 0 || len % hal::PAGE_SIZE_BYTES as u64 != 0 { return None; }
        let mut cursor = 0u64;
        for (index, &(offset, used)) in self.used.iter().enumerate() {
            if offset.checked_sub(cursor)? >= len {
                self.used.insert(index, (cursor, len));
                return Some(cursor);
            }
            cursor = offset.checked_add(used)?;
        }
        if self.size.checked_sub(cursor)? < len { return None; }
        self.used.push((cursor, len));
        Some(cursor)
    }

    /// Release the range that starts at `offset`. # C: O(ranges)
    pub fn free(&mut self, offset: u64) -> bool {
        let Some(index) = self.used.iter().position(|&(start, _)| start == offset) else { return false };
        self.used.remove(index);
        true
    }
}

/// One device's host-visible window (`VIRTIO_GPU_SHM_ID_HOST_VISIBLE`).
pub struct HostVisible {
    pub base_pa: u64,
    pub size: u64,
    pub mm: Spinlock<HostVisibleMm, HostVisibleLockClass>,
}

impl HostVisible {
    /// # C: O(1)
    pub fn new(base_pa: u64, size: u64) -> Self {
        Self { base_pa, size, mm: Spinlock::new(HostVisibleMm::new(size)) }
    }
}

#[cfg(test)]
mod tests {
    use super::HostVisibleMm;
    const PAGE: u64 = hal::PAGE_SIZE_BYTES as u64;

    #[test]
    fn ranges_never_overlap_and_freed_holes_are_reused() {
        let mut mm = HostVisibleMm::new(8 * PAGE);
        let a = mm.alloc(2 * PAGE).unwrap();
        let b = mm.alloc(3 * PAGE).unwrap();
        let c = mm.alloc(3 * PAGE).unwrap();
        assert_eq!((a, b, c), (0, 2 * PAGE, 5 * PAGE));
        assert_eq!(mm.alloc(PAGE), None);
        assert!(mm.free(b));
        assert_eq!(mm.alloc(4 * PAGE), None);
        assert_eq!(mm.alloc(2 * PAGE), Some(2 * PAGE));
        assert_eq!(mm.alloc(PAGE), Some(4 * PAGE));
        assert!(!mm.free(PAGE));
    }

    #[test]
    fn a_partial_page_or_empty_request_is_refused() {
        let mut mm = HostVisibleMm::new(4 * PAGE);
        assert_eq!(mm.alloc(0), None);
        assert_eq!(mm.alloc(PAGE / 2), None);
        assert_eq!(mm.alloc(4 * PAGE), Some(0));
    }
}
