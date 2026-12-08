// Kernel-half table population when another CPU populates the same missing
// table while this one allocates its spare (KI-2210). Two kernel stacks in one
// fresh 2 MiB region both need the same page-table page; the later publisher
// must reuse the published table, never overwrite it.

use core::cell::{Cell, RefCell};

use super::super::*;
use super::harness::*;
use crate::table_frames::with_allocator;

/// Window base: the first 2 MiB region is populated by a sentinel leaf.
const WINDOW: u64 = 0x0000_1234_0000_0000;
/// Two leaves in the window's fourth 2 MiB region, which has no table yet.
const VA_A: u64 = WINDOW + 0x60_0000;
const VA_B: u64 = WINDOW + 0x60_5000;

fn root() -> u64 {
    // SAFETY: hosted walker; reads the address of the static fake root.
    unsafe { HostWalker::read_pt_base(0) }
}

/// One `MmuOps::map`-shaped install: spare allocated outside the locked walk.
fn install(va: u64, pa: u64, alloc: impl FnMut() -> Option<u64>, free: impl FnMut(u64))
    -> Result<Option<u64>, WalkErr> {
    let leaf = HostWalker::pack_4k_leaf(pa, crate::PageFlags::READ);
    with_allocator(|spare| {
        // SAFETY: hosted tree serialized by SERIAL; the single test thread is the lock holder.
        unsafe { install_leaf_with_spare::<HostWalker>(root(), va, 3, leaf, TEST_HHDM_OFFSET, spare) }
    }, alloc, free)
}

#[test]
fn population_during_spare_allocation_keeps_both_leaves() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pages = RefCell::new(reset());
    let mk = || -> Option<u64> {
        let p = alloc::boxed::Box::new(AlignedTable([0u64; ENTRIES_PER_TABLE]));
        let pa = p.0.as_ptr() as u64;
        pages.borrow_mut().push(p);
        Some(pa)
    };
    let freed = Cell::new(0u32);
    assert_eq!(install(WINDOW, 0x1000, || mk(), |_| panic!("sentinel spare unused")), Ok(None));
    // CPU A misses the region's table and allocates a spare; CPU B maps VA_B
    // to completion in that window, publishing the table first.
    let mut raced = false;
    let alloc_a = || -> Option<u64> {
        if !raced {
            raced = true;
            assert_eq!(install(VA_B, 0xb000, || mk(), |_| panic!("B spare unused")), Ok(None));
        }
        mk()
    };
    assert_eq!(install(VA_A, 0xa000, alloc_a, |_| freed.set(freed.get() + 1)), Ok(None));
    // SAFETY: hosted tree serialized by SERIAL.
    let (ta, tb) = unsafe { (translate_at_va::<HostWalker>(VA_A, 0), translate_at_va::<HostWalker>(VA_B, 0)) };
    assert_eq!(ta.map(|t| t.0), Some(0xa000), "A's leaf must be reachable");
    assert_eq!(tb.map(|t| t.0), Some(0xb000), "B's leaf must survive A's late population");
    assert_eq!(freed.get(), 1, "A's unused spare is returned");
}

#[test]
fn missing_levels_are_populated_one_spare_at_a_time() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pages = RefCell::new(reset());
    let allocs = Cell::new(0u32);
    let mut mk = || -> Option<u64> {
        allocs.set(allocs.get() + 1);
        let p = alloc::boxed::Box::new(AlignedTable([0u64; ENTRIES_PER_TABLE]));
        let pa = p.0.as_ptr() as u64;
        pages.borrow_mut().push(p);
        Some(pa)
    };
    assert_eq!(install(VA_A, 0xa000, &mut mk, |_| panic!("no spare left over")), Ok(None));
    assert_eq!(allocs.get(), 3, "L1, L2 and L3 tables each allocated once");
    // A different frame at the same VA is displaced and reported.
    assert_eq!(install(VA_A, 0xc000, &mut mk, |_| panic!("no spare needed")),
               Ok(Some(HostWalker::pack_4k_leaf(0xa000, crate::PageFlags::READ))));
    // SAFETY: hosted tree serialized by SERIAL.
    assert_eq!(unsafe { translate_at_va::<HostWalker>(VA_A, 0) }.map(|t| t.0), Some(0xc000));
}
