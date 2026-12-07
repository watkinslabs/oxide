//! Shared image map addresses (`get_image_map_address`): one address per image
//! file, taken top-down from the image ranges with a granularity gap, held while
//! any section or view of the image lives and returned with the last of them.
//! The holder is the image's mapping record: sections own it and every view
//! retains it as its mapped file (`vm_file`), so the VMA lifetime is the hold.
use alloc::{collections::BTreeMap, sync::{Arc, Weak}, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};

/// The 32-bit and 64-bit image ranges as `(base, size)`.
pub const IMAGE_RANGE_32: (u64, u64) = (0x6000_0000, 0x1c00_0000);
pub const IMAGE_RANGE_64: (u64, u64) = (0x6000_0000_0000, 0x1000_0000_0000);
/// Allocation granularity mask; every address leaves one granule free after it.
pub const GRANULARITY_MASK: u64 = 0xffff;

/// Free blocks of one range, highest base first.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct AddrRanges { pub free: Vec<(u64, u64)> }

impl AddrRanges {
    /// A range wholly free. # C: O(1)
    pub fn new((base, size): (u64, u64)) -> Self { Self { free: alloc::vec![(base, size)] } }

    /// Take `size` bytes from the top of the highest block that holds them. # C: O(N_free)
    pub fn assign(&mut self, size: u64) -> Option<u64> {
        let block = self.free.iter_mut().find(|block| block.1 >= size)?;
        block.1 -= size;
        Some(block.0 + block.1)
    }

    /// Return `[base, base + size)`, merging with the blocks it touches. # C: O(N_free)
    pub fn release(&mut self, base: u64, mut size: u64) {
        let end = base + size;
        let mut i = 0;
        while i < self.free.len() {
            let (block_base, block_size) = self.free[i];
            if block_base > end { i += 1; continue; }
            if block_base + block_size < base { break; }
            if block_base == end {
                if i + 1 < self.free.len() && self.free[i + 1].0 + self.free[i + 1].1 == base {
                    size += self.free[i].1;
                    self.free.remove(i);
                } else { self.free[i].0 = base; }
            }
            self.free[i].1 += size;
            return;
        }
        self.free.insert(i, (base, size));
    }
}

/// Bytes one image takes from its range: its extent at granularity, plus the gap. # C: O(1)
pub fn reserved_size(map_size: u64) -> u64 {
    ((map_size + GRANULARITY_MASK) & !GRANULARITY_MASK) + GRANULARITY_MASK + 1
}

struct Ranges { r32: AddrRanges, r64: AddrRanges }
static RANGES: Spinlock<Option<Ranges>, TaskListClass> = Spinlock::new(None);
static IMAGES: Spinlock<BTreeMap<u64, Weak<NtImageMap>>, TaskListClass> = Spinlock::new(BTreeMap::new());

fn range_of(ranges: &mut Option<Ranges>, base: u64) -> &mut AddrRanges {
    let ranges = ranges.get_or_insert_with(|| Ranges { r32: AddrRanges::new(IMAGE_RANGE_32), r64: AddrRanges::new(IMAGE_RANGE_64) });
    if base >> 32 != 0 { &mut ranges.r64 } else { &mut ranges.r32 }
}

/// One image file's mapping record: its map address and reserved size, once
/// assigned (zero before). Written only under the range lock.
pub struct NtImageMap { key: u64, addr: AtomicU64, size: AtomicU64 }

impl NtImageMap {
    /// The record of the image file identified by `key` (its inode identity),
    /// shared with every live section and view of it. # C: O(log N_images)
    pub fn for_image(key: u64) -> Arc<Self> {
        let mut images = IMAGES.lock();
        if let Some(live) = images.get(&key).and_then(Weak::upgrade) { return live; }
        let record = Arc::new(Self { key, addr: AtomicU64::new(0), size: AtomicU64::new(0) });
        images.insert(key, Arc::downgrade(&record));
        record
    }

    /// The image's map address, assigning one on first request: a DLL takes
    /// `reserved_size(map_size)` from the range its preferred `base` selects;
    /// anything else, or an exhausted range, is 0 and stays unassigned.
    /// # C: O(N_free)
    pub fn address(&self, base: u64, map_size: u64, dll: bool) -> u64 {
        let mut ranges = RANGES.lock();
        let assigned = self.addr.load(Ordering::Acquire);
        if assigned != 0 || !dll { return assigned; }
        let size = reserved_size(map_size);
        let Some(assigned) = range_of(&mut *ranges, base).assign(size) else { return 0 };
        self.size.store(size, Ordering::Relaxed);
        self.addr.store(assigned, Ordering::Release);
        assigned
    }

    /// The assigned map address, or 0. # C: O(1)
    pub fn current(&self) -> u64 { self.addr.load(Ordering::Acquire) }
}

impl Drop for NtImageMap {
    /// The last section or view of the image is gone: its address returns to
    /// the range and the record leaves the registry. # Ctx: process, no locks held
    fn drop(&mut self) {
        let (assigned, size) = (*self.addr.get_mut(), *self.size.get_mut());
        if assigned != 0 { range_of(&mut *RANGES.lock(), assigned).release(assigned, size); }
        let mut images = IMAGES.lock();
        if images.get(&self.key).is_some_and(|weak| core::ptr::eq(weak.as_ptr(), self)) { images.remove(&self.key); }
    }
}

/// What one image view retains as its mapped file (`vm_file`): the section's
/// share claim and the image's mapping record, released with the view's last
/// VMA.
struct ImageViewFile { _share: Option<vmm::VmaFileRef>, _map: Arc<NtImageMap> }

/// The mapped file every VMA of one image view holds. # C: O(1)
pub fn view_file(share: Option<vmm::VmaFileRef>, map: &Arc<NtImageMap>) -> vmm::VmaFileRef {
    vmm::VmaFileRef::shared(Arc::new(ImageViewFile { _share: share, _map: Arc::clone(map) }))
}

#[cfg(test)] #[path = "image_map_tests.rs"] mod tests;
