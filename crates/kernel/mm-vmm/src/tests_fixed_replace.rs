// MAP_FIXED replacement is one mmap write transaction (KI-2239): the overlap's
// leaves are cleared, its VMAs detached and the new VMA inserted under one
// writer. A concurrent mmap(NULL) can never be handed the replaced range, so a
// replace never silently removes another thread's fresh mapping, and no leaf of
// the replaced mapping survives it. Outside-in twin: tools/conformance/mapfixed-atomic.c.

#![cfg(test)]

use alloc::sync::Arc;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hal::UserVirtAddr;

use crate::address_space::{AddressSpace, MMAP_TOP};
use crate::{MmapPlacement, Vma, VmaBacking, VmaFlags, VmaProt};

const PAGE: u64 = hal::PAGE_SIZE_BYTES;
const ROOT: u64 = 0xb410_0000;
const REGION_PAGES: u64 = 16;
const REGION_LEN: u64 = REGION_PAGES * PAGE;
const REGION: u64 = MMAP_TOP - REGION_LEN;
const ALLOC_LEN: u64 = 2 * PAGE;
const RUN: Duration = Duration::from_millis(1500);
const ALL: VmaProt = VmaProt::READ.union(VmaProt::WRITE).union(VmaProt::EXEC);

/// Hosted leaves of `ROOT`: one entry per populated page. The installed
/// leaf teardown is the only thing that removes the replaced range's entries.
static LEAVES: Mutex<BTreeSet<u64>> = Mutex::new(BTreeSet::new());

fn teardown(mm: &AddressSpace, _vma: &Vma, span: core::ops::Range<u64>) {
    if mm.root_pa() != ROOT { return; }
    LEAVES.lock().unwrap().retain(|va| !span.contains(va));
}

fn va(raw: u64) -> UserVirtAddr { UserVirtAddr::new(raw).expect("test user VA") }
fn anon() -> VmaFlags { VmaFlags::PRIVATE | VmaFlags::ANONYMOUS }

fn place(mm: &AddressSpace, placement: MmapPlacement, len: u64, prot: VmaProt) -> UserVirtAddr {
    mm.mmap_with_may_at_file(placement, len as usize, prot, ALL, anon(), VmaBacking::Anonymous, None)
        .expect("placement")
}

/// Populate pages the way a fault does: only under a VMA that grants access.
fn fault_in(mm: &AddressSpace, start: u64, len: u64) {
    let tree = mm.vmas.read();
    let mut leaves = LEAVES.lock().unwrap();
    for page in (start..start + len).step_by(PAGE as usize) {
        if tree.find_containing(va(page)).is_some_and(|v| v.prot.contains(VmaProt::WRITE)) { leaves.insert(page); }
    }
}

#[test]
fn map_fixed_replace_never_clobbers_a_concurrent_mmap_and_leaves_no_stale_leaf() {
    let _serial = crate::address_space::rwsem_test_serial().lock().unwrap_or_else(|e| e.into_inner());
    crate::install_unmap_leaves_hook(teardown);
    let mm: Arc<AddressSpace> = AddressSpace::new(ROOT).expect("AS::new");
    // The region is the topmost mapping, so a top-down mmap(NULL) would land
    // in it the moment it is a hole.
    place(&mm, MmapPlacement::Fixed(va(REGION)), REGION_LEN, VmaProt::READ | VmaProt::WRITE);
    let stop = AtomicBool::new(false);
    let (clobbered, inside, stale, replaces) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    std::thread::scope(|s| {
        s.spawn(|| {
            let start = Instant::now();
            while start.elapsed() < RUN {
                // mozjemalloc commit, populate, then decommit by MAP_FIXED PROT_NONE.
                place(&mm, MmapPlacement::Fixed(va(REGION)), REGION_LEN, VmaProt::READ | VmaProt::WRITE);
                fault_in(&mm, REGION, REGION_LEN);
                place(&mm, MmapPlacement::Fixed(va(REGION)), REGION_LEN, VmaProt::empty());
                let left = LEAVES.lock().unwrap().range(REGION..REGION + REGION_LEN).count() as u64;
                stale.fetch_add(left, Ordering::Relaxed);
                replaces.fetch_add(2, Ordering::Relaxed);
            }
            stop.store(true, Ordering::Release);
        });
        for _ in 0..3 {
            s.spawn(|| while !stop.load(Ordering::Acquire) {
                let got = place(&mm, MmapPlacement::Advisory(None), ALLOC_LEN, VmaProt::READ | VmaProt::WRITE).as_u64();
                if (REGION..REGION + REGION_LEN).contains(&got) { inside.fetch_add(1, Ordering::Relaxed); }
                fault_in(&mm, got, ALLOC_LEN);
                // The mapping this thread was handed must still be its own.
                let mine = mm.find_vma(va(got))
                    .is_some_and(|v| v.prot.contains(VmaProt::WRITE) && v.start.as_u64() <= got && v.end.as_u64() >= got + ALLOC_LEN);
                if !mine { clobbered.fetch_add(1, Ordering::Relaxed); continue; }
                mm.zap_range(va(got), ALLOC_LEN as usize, true, |vma, span| teardown(&mm, vma, span)).expect("munmap");
            });
        }
    });
    assert!(replaces.load(Ordering::Relaxed) > 1000, "the race must actually run");
    assert_eq!(clobbered.load(Ordering::Relaxed), 0, "a concurrent mmap lost its mapping to a MAP_FIXED replace");
    assert_eq!(inside.load(Ordering::Relaxed), 0, "a concurrent mmap was handed the range being replaced");
    assert_eq!(stale.load(Ordering::Relaxed), 0, "a leaf of the replaced mapping survived the replace");
}

/// A replace that refuses (sealed overlap) changes nothing: the old mapping
/// and its leaves stay, the new VMA is not inserted.
#[test]
fn refused_map_fixed_replace_keeps_the_old_mapping_and_its_leaves() {
    const SEALED_ROOT: u64 = 0xb410_1000;
    let _serial = crate::address_space::rwsem_test_serial().lock().unwrap_or_else(|e| e.into_inner());
    crate::install_unmap_leaves_hook(teardown);
    let mm: Arc<AddressSpace> = AddressSpace::new(SEALED_ROOT).expect("AS::new");
    let base = 0x4000_0000;
    place(&mm, MmapPlacement::Fixed(va(base)), 2 * PAGE, VmaProt::READ | VmaProt::WRITE);
    mm.mseal_range(va(base), va(base + 2 * PAGE)).expect("mseal");
    let r = mm.mmap_with_may_at_file(MmapPlacement::Fixed(va(base)), PAGE as usize, VmaProt::empty(), ALL,
        anon(), VmaBacking::Anonymous, None);
    assert!(matches!(r, Err(crate::MmapError::Vmm(crate::Error::Perm))));
    let v = mm.find_vma(va(base)).expect("old mapping kept");
    assert_eq!((v.start.as_u64(), v.end.as_u64()), (base, base + 2 * PAGE));
    assert!(v.prot.contains(VmaProt::WRITE));
}
