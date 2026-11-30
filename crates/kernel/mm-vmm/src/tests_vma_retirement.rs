use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicUsize, Ordering};
use hal::UserVirtAddr;
use crate::{AddressSpace, Error, FileBacking, FileBackingError, VmaBacking, VmaFlags, VmaProt};

struct Release {
    mm: Weak<AddressSpace>,
    result: Arc<AtomicUsize>,
}

impl FileBacking for Release {
    fn size_hint(&self) -> u64 { 4096 }
    fn read_at(&self, _: u64, _: &mut [u8]) -> Result<usize, FileBackingError> { Ok(0) }
}

impl Drop for Release {
    fn drop(&mut self) {
        let mm = self.mm.upgrade().unwrap();
        let unlocked = mm.try_write_reclaim_vmas().is_some();
        self.result.store(if unlocked { 2 } else { 1 }, Ordering::Release);
    }
}

fn backing(mm: &Arc<AddressSpace>) -> (VmaBacking, Arc<AtomicUsize>) {
    let result = Arc::new(AtomicUsize::new(0));
    let release = Release { mm: Arc::downgrade(mm), result: result.clone() };
    (VmaBacking::File { backing: Arc::new(release), off: 0 }, result)
}

#[test]
fn zap_keeps_backing_until_page_teardown_and_unlock() {
    let mm = AddressSpace::new(0).unwrap();
    let (file, result) = backing(&mm);
    let va = mm.mmap(None, 4096, VmaProt::READ, VmaFlags::PRIVATE, file, false).unwrap();
    let mut visited = false;
    mm.zap_range(va, 4096, true, |_, _| {
        assert!(mm.try_write_reclaim_vmas().is_none());
        assert_eq!(result.load(Ordering::Acquire), 0);
        visited = true;
    }).unwrap();
    assert!(visited);
    assert_eq!(result.load(Ordering::Acquire), 2);
}

#[test]
fn fixed_replace_and_failed_incoming_mapping_release_unlocked() {
    let mm = AddressSpace::new(0).unwrap();
    let (original, removed) = backing(&mm);
    let va = mm.mmap(None, 4096, VmaProt::READ, VmaFlags::PRIVATE, original, false).unwrap();
    let (incoming, rejected) = backing(&mm);
    let invalid = UserVirtAddr::new(va.as_u64() + 1).unwrap();
    assert_eq!(mm.mmap(Some(invalid), 4096, VmaProt::READ, VmaFlags::PRIVATE, incoming, true), Err(Error::Inval));
    assert_eq!(removed.load(Ordering::Acquire), 0);
    mm.mmap(Some(va), 4096, VmaProt::READ, VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
    assert_eq!((rejected.load(Ordering::Acquire), removed.load(Ordering::Acquire)), (2, 2));
}

#[test]
fn failed_remap_move_releases_displaced_file_after_rollback() {
    let mm = AddressSpace::new(0).unwrap();
    let old = UserVirtAddr::new(0x400_000).unwrap();
    let new = UserVirtAddr::new(0x800_000).unwrap();
    mm.mmap(Some(old), 4096, VmaProt::READ, VmaFlags::PRIVATE, VmaBacking::Anonymous, true).unwrap();
    let (file, result) = backing(&mm);
    mm.mmap(Some(new), 4096, VmaProt::READ, VmaFlags::PRIVATE, file, true).unwrap();
    let moved = mm.mremap_full_with_move(old, 4096, 4096, true, true, false, Some(new),
        &mut |_, _, _| Err(Error::NoMem), &mut |_, _| {});
    assert_eq!(moved, Err(Error::NoMem));
    assert!(mm.find_vma(old).is_some());
    assert!(mm.find_vma(new).is_none());
    assert_eq!(result.load(Ordering::Acquire), 2);
}
