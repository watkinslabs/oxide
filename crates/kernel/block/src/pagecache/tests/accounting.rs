//! The resident-page count (`nr_cached`, the cache's `NR_FILE_PAGES`) is the
//! sum of the live trees across every insert and removal path, and an evicted
//! page gives its frame back.

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;

use crate::blockdev::BlockDevice;
use crate::pagecache::tests::{fresh_machine, released_for, with_frames, CountingDisk};
use crate::pagecache::{nr_cached, shrink, PageCache};
use crate::types::{BlockError, InodeId, PAGE_BYTES};

const INO: InodeId = InodeId(7);
const PG: u64 = PAGE_BYTES as u64;

fn page(byte: u8) -> alloc::vec::Vec<u8> { vec![byte; PAGE_BYTES] }

#[test]
fn every_insert_and_removal_path_steps_the_count_once() {
    let _m = fresh_machine();
    let disk = CountingDisk::new(16);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let pc = PageCache::new();
    pc.read_page(INO, 0, &dev).unwrap();
    pc.read_page(INO, PG, &dev).unwrap();
    for i in 2..6u64 { assert!(pc.insert_new(INO, i * PG, page(i as u8), 0, usize::MAX)); }
    assert!(!pc.insert_new(INO, 2 * PG, page(9), 0, usize::MAX), "a present index is declined");
    assert_eq!(nr_cached(), 6, "read fills and offered pages both count");

    let err = pc.read_page_with(INO, 6 * PG, || Err(BlockError::Eio));
    assert!(err.is_err());
    assert_eq!(nr_cached(), 6, "a failed fetch takes its placeholder back off");

    pc.invalidate_range(INO, 0, PG);
    assert_eq!(nr_cached(), 5, "truncate's removal");
    assert_eq!(pc.try_invalidate_range(INO, 1, 1), 1);
    assert_eq!(nr_cached(), 4, "the hint's eviction");
    shrink(8);
    shrink(8);
    assert_eq!(nr_cached(), pc.cached_count(), "reclaim's eviction");

    assert!(pc.insert_new(InodeId(8), 0, page(1), 0, usize::MAX));
    pc.invalidate(InodeId(8));
    assert_eq!(nr_cached(), pc.cached_count(), "whole-inode invalidation");
}

#[test]
fn a_mapping_held_past_its_cache_counts_until_its_last_holder_goes() {
    let _m = fresh_machine();
    let pc = PageCache::new();
    for i in 0..3u64 { assert!(pc.insert_new(INO, i * PG, page(0), 0, usize::MAX)); }
    let held = pc.mapping(INO).unwrap();
    drop(pc);
    assert_eq!(nr_cached(), 3, "the pages are still resident while the mapping lives");
    drop(held);
    assert_eq!(nr_cached(), 0);
}

#[test]
fn a_cache_page_is_a_frame_and_reclaim_gives_the_frame_back() {
    let _m = fresh_machine();
    with_frames();
    let pc = PageCache::new();
    assert!(pc.insert_new(INO, 0, page(0x3C), 0, usize::MAX));
    let pa = pc.frame_of(INO, 0).expect("a cache page lives in a frame from its first byte");
    let p = pc.lookup(INO, 0).unwrap();
    assert_eq!(&p.data.lock()[..], &page(0x3C)[..]);
    drop(p);
    // First pass clears the reference the lookup left; the second evicts.
    shrink(4);
    assert_eq!(shrink(4), 1);
    assert_eq!(released_for(pa), 1, "eviction hands the frame back to the allocator");
}
