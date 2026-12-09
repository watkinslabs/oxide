//! A cached page as a machine frame, and the two eviction paths that must leave
//! a mapped one alone.
//!
//! What is at stake is not lost bytes. A page dropped from the cache while a
//! user page table still points at its frame leaves the mapper writing memory
//! the cache has stopped tracking, and the next fill of the same offset takes a
//! DIFFERENT frame — two live copies of one page, disagreeing about the file for
//! as long as both exist. Both paths that can drop a clean page have to see it:
//! the hint (`try_invalidate_range`) and reclaim (`shrink`).

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;

use crate::blockdev::BlockDevice;
use crate::pagecache::tests::{fresh_machine, set_all_mapped, with_frames, CountingDisk};
use crate::pagecache::{nr_cached, shrink, PageCache};
use crate::types::{InodeId, PAGE_BYTES};

const INO: InodeId = InodeId(1);
fn page(byte: u8) -> alloc::vec::Vec<u8> { vec![byte; PAGE_BYTES] }

/// A resident page lives in a frame from its fill, so a mapper and reclaim both
/// meet the same address, and it never moves.
#[test]
fn a_filled_page_is_a_frame_whose_address_never_moves() {
    let _m = fresh_machine();
    with_frames();
    set_all_mapped(false);
    let disk = CountingDisk::new(8);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let pc = PageCache::new();
    pc.read_page(INO, 0, &dev).expect("fill");

    let pa = pc.frame_of(INO, 0).expect("a filled page already has its frame");
    assert_eq!(pc.ensure_frame(INO, 0), Some(pa), "a mapper is handed that same frame");
    assert_eq!(pc.frame_of(INO, 0), Some(pa), "asking twice does not move it");
}

/// The bytes survive the conversion, so a mapper sees the file rather than an
/// empty page.
#[test]
fn the_frame_a_page_moves_into_holds_the_pages_bytes() {
    let _m = fresh_machine();
    with_frames();
    set_all_mapped(false);
    let disk = CountingDisk::new(8);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let pc = PageCache::new();
    pc.write_page(INO, 0, &page(0x3C), &dev).expect("write");
    let pa = pc.ensure_frame(INO, 0).expect("frame");
    let base = crate::pagecache::tests::test_frame_ptr(pa).expect("frame pointer");
    // SAFETY: the page's own frame, read within its PAGE_BYTES span.
    let seen = unsafe { core::slice::from_raw_parts(base, PAGE_BYTES) };
    assert_eq!(seen, &page(0x3C)[..], "the mapper sees what the page held");
}

/// A page absent from the cache has no frame, and asking for one does not
/// invent it: a residency question must not fill.
#[test]
fn an_absent_page_has_no_frame_and_asking_does_not_fill_one() {
    let _m = fresh_machine();
    with_frames();
    set_all_mapped(false);
    let pc = PageCache::new();
    assert_eq!(pc.frame_of(INO, 0), None);
    assert_eq!(pc.ensure_frame(INO, 0), None, "a page the cache does not hold is not made mappable");
    assert_eq!(nr_cached(), 0, "and nothing was published to answer the question");
}

/// The HINT leaves a mapped page alone.
#[test]
fn a_hint_does_not_drop_a_page_a_user_page_table_maps() {
    let _m = fresh_machine();
    with_frames();
    let disk = CountingDisk::new(8);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let pc = PageCache::new();
    pc.read_page(INO, 0, &dev).expect("fill");
    pc.ensure_frame(INO, 0).expect("frame");

    set_all_mapped(false);
    assert!(!pc.page_user_mapped(INO, 0));
    set_all_mapped(true);
    assert!(pc.page_user_mapped(INO, 0), "the provider is what answers this, and it is installed");

    assert_eq!(pc.try_invalidate_range(INO, 0, 0), 0, "a mapped page is not a page a hint may spare");
    assert!(pc.frame_of(INO, 0).is_some(), "and it is still the cache's page");

    // Unmapped, the same hint takes it — so the refusal above is the mapping
    // rule and not an unrelated one.
    set_all_mapped(false);
    assert_eq!(pc.try_invalidate_range(INO, 0, 0), 1, "an unmapped clean page is exactly what a hint drops");
}

/// RECLAIM leaves a mapped page alone, for the same reason. Reclaim reaches a
/// clean page by a different route from the hint, so the check has to be on both.
#[test]
fn reclaim_does_not_drop_a_page_a_user_page_table_maps() {
    let _m = fresh_machine();
    with_frames();
    let disk = CountingDisk::new(8);
    let dev: Arc<dyn BlockDevice> = disk.clone();
    let pc = PageCache::new();
    pc.read_page(INO, 0, &dev).expect("fill");
    pc.ensure_frame(INO, 0).expect("frame");
    set_all_mapped(true);

    // Several passes, so a page kept once and then activated is still asked
    // about after it comes back to the inactive list.
    for _ in 0..4 { shrink(8); }
    assert!(pc.frame_of(INO, 0).is_some(), "reclaim must not take a page out from under a mapper");

    set_all_mapped(false);
    let mut freed = 0;
    for _ in 0..4 { freed += shrink(8); }
    assert_eq!(freed, 1, "an unmapped clean page is exactly what reclaim frees");
    assert_eq!(pc.frame_of(INO, 0), None);
}

/// A mapped page reclaim cannot take is activated on its second encounter, so
/// it stops occupying the frontier the clean unmapped pages are taken from.
#[test]
fn a_mapped_page_is_kept_once_then_activated_off_the_reclaim_frontier() {
    let _m = fresh_machine();
    with_frames();
    let pc = PageCache::new();
    assert!(pc.insert_new(INO, 0, page(7), 0, usize::MAX));
    set_all_mapped(true);
    let p = pc.mapping(INO).unwrap().get(0).unwrap();
    assert_eq!(shrink(8), 0);
    assert!(p.flags().contains(crate::types::PageFlags::REFERENCED), "first meeting: kept and marked");
    assert!(!p.is_active());
    assert_eq!(shrink(8), 0);
    assert!(p.is_active(), "second meeting: activated");
    set_all_mapped(false);
}
