//! A target mm is modelled as its own page map (not the running CPU's tables);
//! the walk must pin exactly the frames its VMAs lock, keep them out of
//! reclaim isolation, and release them when the VMA flag clears.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use hal::Pfn;

use super::mlock_pages_range;
use crate::irq_gate::PmmIrq;
use crate::reclaim::{Lru, Reclaim};
use crate::{PageFlags, PageMeta, PageMetaArr};

const PAGE: u64 = hal::PAGE_SIZE_BYTES;
const BASE: u64 = 0x7f00_0000_0000;
const FRAMES: u64 = 4;

/// One target mm: va -> (pfn, VMA VM_LOCKED). Page 2 is absent (never faulted).
struct Target { map: BTreeMap<u64, (u64, bool)> }

impl Target {
    fn new() -> Self {
        let mut map = BTreeMap::new();
        for i in [0u64, 1, 3] { map.insert(BASE + i * PAGE, (i, false)); }
        Self { map }
    }
    fn set_locked(&mut self, start: u64, end: u64, locked: bool) {
        for (va, slot) in self.map.iter_mut() { if *va >= start && *va < end { slot.1 = locked; } }
    }
    fn leaf(&self, va: u64) -> Option<(u64, bool)> { self.map.get(&va).map(|(pfn, l)| (pfn * PAGE, *l)) }
}

fn lru() -> (PageMetaArr, Reclaim<PmmIrq>) {
    let pages: Vec<PageMeta> = (0..FRAMES).map(|_| PageMeta::new()).collect();
    let meta = PageMetaArr::new(0, Box::leak(pages.into_boxed_slice()));
    let reclaim = Reclaim::<PmmIrq>::new();
    for pfn in 0..FRAMES {
        meta.set_flags(Pfn(pfn), PageFlags::ANON).unwrap();
        reclaim.add(&meta, Pfn(pfn), Lru::InactiveAnon).unwrap();
    }
    (meta, reclaim)
}

fn walk(t: &Target, meta: &PageMetaArr, r: &Reclaim<PmmIrq>, start: u64, end: u64) -> usize {
    mlock_pages_range(start, end, |va, apply| match t.leaf(va) {
        Some((pa, locked)) => { apply(pa, locked); true }
        None => false,
    }, |pa, locked| {
        let _ = r.set_unevictable(meta, Pfn(pa / PAGE), locked);
    })
}

/// Drain reclaim isolation and return the pfns it could take.
fn reclaimable(meta: &PageMetaArr, r: &Reclaim<PmmIrq>) -> Vec<u64> {
    let mut out = Vec::new();
    while let Ok(Some(iso)) = r.isolate(meta, Lru::InactiveAnon) {
        out.push(iso.pfn().0);
        r.putback(meta, iso).unwrap();
        if out.len() as u64 > FRAMES { break; }
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[test]
fn lock_marks_target_frames_unevictable_and_they_survive_reclaim() {
    let (meta, r) = lru();
    let mut t = Target::new();
    let (s, e) = (BASE, BASE + 3 * PAGE);
    t.set_locked(s, e, true);
    assert_eq!(walk(&t, &meta, &r, s, e), 2, "two present frames in range; page 2 absent");
    assert!(meta.flags(Pfn(0)).unwrap().contains(PageFlags::UNEVICTABLE));
    assert!(meta.flags(Pfn(1)).unwrap().contains(PageFlags::UNEVICTABLE));
    assert!(!meta.flags(Pfn(3)).unwrap().contains(PageFlags::UNEVICTABLE), "outside the range");
    assert_eq!(r.len(Lru::Unevictable), 2);
    let left = reclaimable(&meta, &r);
    assert!(!left.contains(&0) && !left.contains(&1), "locked frames isolated: {left:?}");
    assert!(left.contains(&3));
}

#[test]
fn unlock_follows_the_cleared_vma_flag_and_frames_become_reclaimable() {
    let (meta, r) = lru();
    let mut t = Target::new();
    let (s, e) = (BASE, BASE + 4 * PAGE);
    t.set_locked(s, e, true);
    walk(&t, &meta, &r, s, e);
    assert_eq!(r.len(Lru::Unevictable), 3);
    t.set_locked(s, BASE + 2 * PAGE, false);
    walk(&t, &meta, &r, s, e);
    assert_eq!(r.len(Lru::Unevictable), 1, "page 3 still in a locked VMA");
    assert_eq!(reclaimable(&meta, &r), alloc::vec![0, 1, 2]);
}

#[test]
fn relock_is_idempotent() {
    let (meta, r) = lru();
    let mut t = Target::new();
    t.set_locked(BASE, BASE + 4 * PAGE, true);
    walk(&t, &meta, &r, BASE, BASE + 4 * PAGE);
    walk(&t, &meta, &r, BASE, BASE + 4 * PAGE);
    assert_eq!(r.len(Lru::Unevictable), 3);
    assert_eq!(r.len(Lru::InactiveAnon), 1);
}
