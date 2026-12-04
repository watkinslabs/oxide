use super::FileRmap;
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::{
    AddressSpace, FileBacking, FileBackingError, VmaBacking, VmaFlags, VmaProt,
};
use alloc::sync::Arc;

struct CacheOwner(AtomicUsize);

impl super::FileCacheOwner for CacheOwner {
    fn reclaim_clean_page(&self, pa: u64, index: u64) -> bool {
        assert_eq!((pa, index), (0x4000, 7));
        self.0.fetch_add(1, Ordering::AcqRel);
        true
    }
}

#[test]
fn file_page_reclaim_dispatches_only_to_its_mapping_owner() {
    let target = FileRmap::new();
    let target_cache = Arc::new(CacheOwner(AtomicUsize::new(0)));
    let target_cache_trait: Arc<dyn super::FileCacheOwner> = target_cache.clone();
    target.bind_cache_owner(Arc::downgrade(&target_cache_trait));
    assert!(target.retain_resident_cache());
    let unrelated = (0..64).map(|_| {
        let mapping = FileRmap::new();
        let cache = Arc::new(CacheOwner(AtomicUsize::new(0)));
        let cache_trait: Arc<dyn super::FileCacheOwner> = cache.clone();
        mapping.bind_cache_owner(Arc::downgrade(&cache_trait));
        assert!(mapping.retain_resident_cache());
        (mapping, cache)
    }).collect::<alloc::vec::Vec<_>>();

    assert!(target.reclaim_clean_page(0x4000, 7));
    assert_eq!(target_cache.0.load(Ordering::Acquire), 1);
    assert!(unrelated.iter().all(|(_, cache)| cache.0.load(Ordering::Acquire) == 0));
    let cache_lifetime = Arc::downgrade(&target_cache);
    drop(target_cache_trait);
    drop(target_cache);
    assert!(cache_lifetime.upgrade().is_some(), "resident mapping must pin its cache");
    target.release_resident_cache();
    assert!(cache_lifetime.upgrade().is_none(), "empty mapping must release its cache pin");
}
use alloc::vec::Vec;
use hal::UserVirtAddr;

struct TestBacking {
    rmap: Arc<FileRmap>,
}

impl FileBacking for TestBacking {
    fn read_at(&self, _off: u64, _dst: &mut [u8]) -> Result<usize, FileBackingError> {
        Ok(0)
    }

    fn size_hint(&self) -> u64 { hal::PAGE_SIZE_BYTES }

    fn file_rmap(&self) -> Option<Arc<FileRmap>> { Some(Arc::clone(&self.rmap)) }
}

fn uva(value: u64) -> UserVirtAddr {
    UserVirtAddr::new(value).unwrap()
}

#[test]
fn file_page_walk_honors_backing_offset_and_interval() {
    let rmap = FileRmap::new();
    let mm = AddressSpace::new(0x9000).unwrap();
    rmap.attach(Arc::downgrade(&mm), 0x4000, 0x6000, 7, true);
    let mut hits = Vec::new();
    rmap.walk_page(8, |target, va| hits.push((target.root_pa(), va))).unwrap();
    assert_eq!(hits, alloc::vec![(0x9000, 0x5000)]);
    assert_eq!(rmap.live_target_count(), 1);
}

#[test]
fn reservation_and_live_maywrite_mapping_exclude_a_write_seal() {
    let rmap = FileRmap::new();
    let pending = rmap.reserve_writable().unwrap();
    assert_eq!(rmap.commit_write_seal(|| true), Err(super::WriteSealError::Busy));
    drop(pending);

    let mm = AddressSpace::new(0xA000).unwrap();
    rmap.attach(Arc::downgrade(&mm), 0x4000, 0x5000, 0, true);
    assert_eq!(rmap.commit_write_seal(|| true), Err(super::WriteSealError::Busy));
    drop(mm);

    assert_eq!(rmap.commit_write_seal(|| true), Ok(true));
    assert!(matches!(rmap.reserve_writable(), Err(crate::Error::Perm)));
}

#[test]
fn read_only_mapping_does_not_block_and_failed_publish_rolls_back() {
    let rmap = FileRmap::new();
    let mm = AddressSpace::new(0xB000).unwrap();
    rmap.attach(Arc::downgrade(&mm), 0x4000, 0x5000, 0, false);
    assert_eq!(rmap.commit_write_seal(|| false), Ok(false));
    assert!(rmap.reserve_writable().is_ok());
    assert_eq!(rmap.commit_write_seal(|| true), Ok(true));
}

#[test]
fn address_space_lifecycle_tracks_maywrite_and_allows_read_only_after_seal() {
    let rmap = FileRmap::new();
    let backing: Arc<dyn FileBacking> =
        Arc::new(TestBacking { rmap: Arc::clone(&rmap) });
    let mm = AddressSpace::new(0xC000).unwrap();
    let file = VmaBacking::File { backing: Arc::clone(&backing), off: 0 };
    let rw = VmaProt::READ | VmaProt::WRITE;
    mm.mmap_with_may(
        Some(uva(0x4000)),
        hal::PAGE_SIZE_BYTES as usize,
        VmaProt::READ,
        rw,
        VmaFlags::SHARED,
        file,
        false,
    ).unwrap();
    assert_eq!(rmap.commit_write_seal(|| true), Err(super::WriteSealError::Busy));
    mm.munmap(uva(0x4000), hal::PAGE_SIZE_BYTES as usize).unwrap();
    assert_eq!(rmap.commit_write_seal(|| true), Ok(true));

    let read_only = VmaBacking::File { backing, off: 0 };
    mm.mmap_with_may(
        Some(uva(0x8000)),
        hal::PAGE_SIZE_BYTES as usize,
        VmaProt::READ,
        VmaProt::READ,
        VmaFlags::SHARED,
        read_only,
        false,
    ).unwrap();
    assert_eq!(
        mm.mprotect(
            uva(0x8000),
            hal::PAGE_SIZE_BYTES as usize,
            VmaProt::READ | VmaProt::WRITE,
        ),
        Err(crate::Error::Access),
    );
}

#[test]
fn forked_shared_maywrite_mapping_remains_visible_after_parent_unmaps() {
    let rmap = FileRmap::new();
    let backing: Arc<dyn FileBacking> =
        Arc::new(TestBacking { rmap: Arc::clone(&rmap) });
    let parent = AddressSpace::new(0xD000).unwrap();
    parent.mmap_with_may(
        Some(uva(0x4000)),
        hal::PAGE_SIZE_BYTES as usize,
        VmaProt::READ,
        VmaProt::READ | VmaProt::WRITE,
        VmaFlags::SHARED,
        VmaBacking::File { backing, off: 0 },
        false,
    ).unwrap();
    let child = parent.fork(0xE000).unwrap();
    parent.munmap(uva(0x4000), hal::PAGE_SIZE_BYTES as usize).unwrap();
    assert_eq!(rmap.commit_write_seal(|| true), Err(super::WriteSealError::Busy));
    child.munmap(uva(0x4000), hal::PAGE_SIZE_BYTES as usize).unwrap();
    assert_eq!(rmap.commit_write_seal(|| true), Ok(true));
}

#[test]
fn unmapping_a_merged_vma_retires_each_original_rmap_edge() {
    let rmap = FileRmap::new();
    let backing: Arc<dyn FileBacking> =
        Arc::new(TestBacking { rmap: Arc::clone(&rmap) });
    let mm = AddressSpace::new(0xF000).unwrap();
    let rw = VmaProt::READ | VmaProt::WRITE;
    for (va, off) in [(0x4000, 0), (0x5000, hal::PAGE_SIZE_BYTES)] {
        mm.mmap_with_may(
            Some(uva(va)),
            hal::PAGE_SIZE_BYTES as usize,
            VmaProt::READ,
            rw,
            VmaFlags::SHARED,
            VmaBacking::File { backing: Arc::clone(&backing), off },
            false,
        ).unwrap();
    }
    assert_eq!(rmap.live_target_count(), 1);
    mm.munmap(uva(0x4000), 2 * hal::PAGE_SIZE_BYTES as usize).unwrap();
    assert_eq!(rmap.live_target_count(), 0);
    assert_eq!(rmap.commit_write_seal(|| true), Ok(true));
}

#[test]
fn split_reject_and_neighbor_merge_keep_precise_writable_intervals() {
    let rmap = FileRmap::new();
    let backing: Arc<dyn FileBacking> = Arc::new(TestBacking { rmap: rmap.clone() });
    let mm = AddressSpace::new(0x21_000).unwrap();
    mm.mmap(Some(uva(0x4000)), 0x3000, VmaProt::READ, VmaFlags::SHARED,
        VmaBacking::File { backing, off: 0x9000 }, true).unwrap();
    assert_eq!(mm.vmas.write().mprotect_range(uva(0x5000), uva(0x8000), VmaProt::WRITE), Err(crate::Error::Inval));
    assert_eq!(rmap.live_target_count(), 1);
    let mut first = true;
    let mut seen = [false; 3];
    rmap.walk_range(9, 12, |_, va, page, pages| {
        if first {
            first = false;
            mm.mprotect(uva(0x5000), 0x1000, VmaProt::WRITE).unwrap();
            assert_eq!(rmap.live_target_count(), 3);
        }
        assert_eq!(va, 0x4000 + (page - 9) * hal::PAGE_SIZE_BYTES);
        for n in page..page + pages { seen[(n - 9) as usize] = true; }
    }).unwrap();
    assert_eq!(seen, [true; 3]);
    mm.mprotect(uva(0x5000), 0x1000, VmaProt::READ).unwrap();
    assert_eq!(rmap.live_target_count(), 1);
    assert_eq!(rmap.commit_write_seal(|| true), Err(super::WriteSealError::Busy));
    for page in 9..12 {
        let mut hits = Vec::new();
        rmap.walk_page(page, |_, va| hits.push(va)).unwrap();
        assert_eq!(hits, alloc::vec![0x4000 + (page - 9) * hal::PAGE_SIZE_BYTES]);
    }
}

#[test]
fn private_maywrite_does_not_exclude_file_write_seal() {
    let owner = FileRmap::new();
    let backing = Arc::new(TestBacking { rmap: owner.clone() });
    let mm = AddressSpace::new(0x22_000).unwrap();
    mm.mmap(Some(uva(0x4000)), 0x1000, VmaProt::WRITE, VmaFlags::PRIVATE,
        VmaBacking::File { backing, off: 0 }, true).unwrap();
    assert_eq!(owner.live_target_count(), 1);
    assert_eq!(owner.commit_write_seal(|| true), Ok(true));
}

#[test]
fn private_and_shared_vmas_share_the_canonical_file_interval_owner() {
    let rmap = FileRmap::new();
    let backing: Arc<dyn FileBacking> =
        Arc::new(TestBacking { rmap: Arc::clone(&rmap) });
    let mm = AddressSpace::new(0x11_000).unwrap();
    for (va, flags) in [(0x4000, VmaFlags::PRIVATE), (0x8000, VmaFlags::SHARED)] {
        mm.mmap_with_may(
            Some(uva(va)),
            2 * hal::PAGE_SIZE_BYTES as usize,
            VmaProt::READ,
            VmaProt::READ | VmaProt::WRITE,
            flags,
            VmaBacking::File { backing: Arc::clone(&backing), off: 7 * hal::PAGE_SIZE_BYTES },
            false,
        ).unwrap();
    }
    let mut hits = Vec::new();
    rmap.walk_range(8, 9, |target, va, page, pages| {
        hits.push((target.root_pa(), va, page, pages));
    }).unwrap();
    hits.sort_unstable();
    assert_eq!(hits, alloc::vec![(0x11_000, 0x5000, 8, 1), (0x11_000, 0x9000, 8, 1)]);
    let mut tears = 0;
    assert!(!mm.tear_file_page_if(uva(0x5000), &rmap, 7, |_| { tears += 1; true }));
    assert_eq!(tears, 0, "a stale page-index candidate cannot tear a leaf");
    mm.account_pte_install_at(uva(0x5000));
    assert!(mm.tear_file_page_if(uva(0x5000), &rmap, 8, |_| { tears += 1; true }));
    assert_eq!(tears, 1, "the live private file page reaches the machine half once");
}

#[test]
fn writeback_rearms_shared_alias_with_mmap_exclusive_and_flushes_without_pt_lock() {
    let owner = FileRmap::new();
    let backing: Arc<dyn FileBacking> = Arc::new(TestBacking { rmap: owner.clone() });
    let mm = AddressSpace::new(0x23000).unwrap();
    for (va, flags, may) in [
        (0x4000, VmaFlags::SHARED, VmaProt::READ | VmaProt::WRITE),
        (0x8000, VmaFlags::PRIVATE, VmaProt::READ | VmaProt::WRITE),
        (0xc000, VmaFlags::SHARED, VmaProt::READ),
    ] {
        mm.mmap_with_may(Some(uva(va)), 0x2000, VmaProt::READ, may, flags,
            VmaBacking::File { backing: backing.clone(), off: 0x7000 }, true).unwrap();
    }
    let _exclusive = mm.vmas.write();
    let mut protected = None;
    let mut flushed = None;
    owner.clean_shared_page(8, |target, va| {
        assert!(target.try_reclaim_pt().is_none());
        assert_eq!(protected.replace(va), None);
        true
    }, |target, va| {
        assert!(target.try_reclaim_pt().is_some());
        assert_eq!(owner.live_target_count(), 3);
        flushed = Some(va);
    });
    assert_eq!((protected, flushed), (Some(0x5000), Some(0x5000)));
}

#[test]
fn replaced_shared_interval_never_authorizes_an_old_writeback_visit() {
    let owner = FileRmap::new();
    let backing: Arc<dyn FileBacking> = Arc::new(TestBacking { rmap: owner.clone() });
    let mm = AddressSpace::new(0x24000).unwrap();
    let install = |off| mm.mmap(Some(uva(0x4000)), 0x1000, VmaProt::READ | VmaProt::WRITE,
        VmaFlags::SHARED, VmaBacking::File { backing: backing.clone(), off }, true).unwrap();
    install(0);
    for index in 0..128 {
        owner.visit_range(index, index + 1, |seq, target, va, _, _| {
            mm.munmap(uva(va), 0x1000).unwrap();
            install((index + 1) * hal::PAGE_SIZE_BYTES);
            assert!(!owner.with_writable_pte(seq, &target, || panic!("stale VA reused")));
        });
    }
    let mut last = None;
    owner.clean_shared_page(128, |_, va| { last = Some(va); false },
        |_, _| panic!("unchanged PTE flushed"));
    assert_eq!(last, Some(0x4000));
}
