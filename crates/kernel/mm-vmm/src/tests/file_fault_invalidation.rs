use super::*;
use core::sync::atomic::{AtomicBool, Ordering};

struct InvalidatedFrame {
    owner: Arc<crate::FileRmap>,
    cache: Arc<MockMapping>,
    invalidate: AtomicBool,
}

impl FileBacking for InvalidatedFrame {
    fn size_hint(&self) -> u64 { PG }
    fn file_rmap(&self) -> Option<Arc<crate::FileRmap>> { Some(self.owner.clone()) }
    fn read_at(&self, off: u64, dst: &mut [u8]) -> Result<usize, FileBackingError> {
        self.cache.read_at(off, dst)
    }
    fn shared_frame(&self, off: u64) -> Result<Option<SharedFrame>, FileBackingError> {
        let selected = self.cache.shared_frame(off)?;
        if self.invalidate.swap(false, Ordering::AcqRel) {
            self.owner.unmap_truncate_range(off / PG, off / PG + 1);
        }
        Ok(selected)
    }
}

#[test]
fn invalidate_between_frame_selection_and_pte_install_requires_refault() {
    reset();
    let (root, va) = (0x1000, 0x60_0000);
    let backing = Arc::new(InvalidatedFrame {
        owner: crate::FileRmap::new(), cache: MockMapping::new(), invalidate: AtomicBool::new(true),
    });
    let space = mmap_file(root, va, backing.clone(), VmaFlags::SHARED);
    fault(&space, root, va, WR);
    assert!(MultiMmu::translate(Va(va)).is_none());
    assert_eq!(rc_get(backing.cache.frame(0)), 0);
    fault(&space, root, va, RD);
    assert_eq!(cur_pa(root, va), backing.cache.frame(0));
    backing.invalidate.store(true, Ordering::Release);
    fault(&space, root, va, WR);
    assert!(!MultiMmu::translate(Va(va)).unwrap().1.contains(PageFlags::WRITE));
    fault(&space, root, va, WR);
    assert!(MultiMmu::translate(Va(va)).unwrap().1.contains(PageFlags::WRITE));
    assert_eq!(rc_get(backing.cache.frame(0)), 1);
}
