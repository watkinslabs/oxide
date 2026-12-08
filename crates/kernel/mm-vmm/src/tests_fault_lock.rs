// mmap-semaphore discipline of the demand-fault path. A first touch of an
// anonymous mapping prepares its rmap owner; that step must never wait for the
// mapping semaphore while the same task still holds it (a self-deadlock that
// also strands every sibling fault queued behind the waiting writer), and many
// threads first-touching one mm must all complete.

#![cfg(test)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::RefCell;
use std::collections::HashMap;
use std::sync::mpsc;
use std::thread_local;
use std::time::Duration;

use hal::{MmuOps, Pa, PageFlags, PageSize, Va};

use crate::address_space::AddressSpace;
use crate::vma::{FaultAccess, FaultKind, VmaBacking, VmaFlags, VmaProt};

const BASE: u64 = 0x5000_0000;
const PAGE: u64 = hal::PAGE_SIZE_BYTES;
const THREADS: u64 = 4;
const PAGES_PER_THREAD: u64 = 8;
const DEADLINE: Duration = Duration::from_secs(10);

thread_local! { static LEAVES: RefCell<HashMap<u64, (u64, u64)>> = RefCell::new(HashMap::new()); }

/// Per-thread hosted page table: the semaphore and VMA tree under test are
/// shared; leaves need not be.
struct LeafMmu;

impl MmuOps for LeafMmu {
    unsafe fn map(va: Va, pa: Pa, flags: PageFlags, _size: PageSize) -> Option<Pa> {
        LEAVES.with(|l| l.borrow_mut().insert(va.0, (pa.0, flags.bits())).map(|(old, _)| Pa(old)))
    }
    unsafe fn unmap(va: Va, _size: PageSize) { LEAVES.with(|l| { l.borrow_mut().remove(&va.0); }); }
    fn translate(va: Va) -> Option<(Pa, PageFlags)> {
        LEAVES.with(|l| l.borrow().get(&va.0).map(|(pa, f)| (Pa(*pa), PageFlags::from_bits_truncate(*f))))
    }
    unsafe fn flush_va(_va: Va) {}
    fn flush_all_local() {}
    unsafe fn map_at(_root: u64, va: Va, pa: Pa, flags: PageFlags, _size: PageSize, _spare: &mut Option<u64>)
        -> Result<(), hal::pt_walker::WalkErr>
    {
        LEAVES.with(|l| { l.borrow_mut().insert(va.0, (pa.0, flags.bits())); });
        Ok(())
    }
    unsafe fn activate(_root_pa: u64) {}
}

fn frame() -> Option<u64> {
    use std::alloc::{alloc_zeroed, Layout};
    // SAFETY: non-zero page layout; the hosted frame is leaked for the test's lifetime.
    Some(unsafe { alloc_zeroed(Layout::from_size_align(PAGE as usize, PAGE as usize).unwrap()) } as u64)
}

fn fresh_anon_mm() -> Arc<AddressSpace> {
    let mm = AddressSpace::new(0).expect("AS::new");
    mm.mmap(Some(hal::UserVirtAddr::new(BASE).unwrap()), (THREADS * PAGES_PER_THREAD * PAGE) as usize,
        VmaProt::READ | VmaProt::WRITE, VmaFlags::PRIVATE | VmaFlags::ANONYMOUS, VmaBacking::Anonymous, true)
        .expect("mmap anon");
    mm
}

fn first_touch(mm: &AddressSpace, va: u64) -> crate::KResult<()> {
    // SAFETY: hosted per-thread page table; frames are leaked host pages mirrored at hhdm 0.
    unsafe {
        mm.handle_page_fault_cow_rmap::<LeafMmu, _, _, _, _, _, _, _, _, _>(
            hal::UserVirtAddr::new(va).unwrap(), FaultKind::NotPresent { access: FaultAccess::Write }, 0, false,
            frame, |_| 1, |_| {}, |_, _, _| {}, |_| {}, |_| false, || Ok(()), || {}, |_| {},
        )
    }
}

/// Run `threads` workers that each first-touch their own pages; `None` when
/// any worker failed to finish by the deadline (a wedged fault).
fn fault_from_threads(mm: &Arc<AddressSpace>, threads: u64) -> Option<Vec<crate::KResult<()>>> {
    let (tx, rx) = mpsc::channel();
    for t in 0..threads {
        let (mm, tx) = (Arc::clone(mm), tx.clone());
        std::thread::spawn(move || {
            for p in 0..PAGES_PER_THREAD {
                let _ = tx.send(first_touch(&mm, BASE + (t * PAGES_PER_THREAD + p) * PAGE));
            }
        });
    }
    (0..threads * PAGES_PER_THREAD).map(|_| rx.recv_timeout(DEADLINE).ok()).collect()
}

#[test]
fn a_first_touch_that_prepares_the_anon_owner_completes() {
    let _serial = crate::address_space::rwsem_test_serial().lock().unwrap_or_else(|e| e.into_inner());
    let mm = fresh_anon_mm();
    assert!(mm.find_vma(hal::UserVirtAddr::new(BASE).unwrap()).unwrap().anon_vma.is_none());
    let done = fault_from_threads(&mm, 1).expect("first-touch fault wedged on the mapping semaphore");
    assert!(done.iter().all(|r| r.is_ok()), "{done:?}");
    assert!(mm.find_vma(hal::UserVirtAddr::new(BASE).unwrap()).unwrap().anon_vma.is_some());
}

#[test]
fn concurrent_first_touch_faults_on_one_mm_all_complete() {
    let _serial = crate::address_space::rwsem_test_serial().lock().unwrap_or_else(|e| e.into_inner());
    let mm = fresh_anon_mm();
    let done = fault_from_threads(&mm, THREADS).expect("a concurrent fault wedged on the mapping semaphore");
    assert!(done.iter().all(|r| r.is_ok()), "{done:?}");
    assert_eq!(mm.vmas_for_test().iter().filter(|v| v.anon_vma.is_some()).count(), 1,
        "every thread shares the one prepared owner");
}

/// Linux lockdep's recursive-locking check: across the whole first-touch path
/// the task never waits for the mapping semaphore it already holds.
#[cfg(feature = "debug-lockdep")]
#[test]
fn the_fault_path_never_waits_for_a_mapping_semaphore_it_holds() {
    use core::cell::Cell;
    use sync::{lock_order::{cycle_count, set_hook, TaskLocks}, lockdep::Ctx};
    thread_local! {
        static ENABLED: Cell<bool> = const { Cell::new(false) };
        static TASK: TaskLocks = const { TaskLocks::new() };
    }
    let _serial = crate::address_space::rwsem_test_serial().lock().unwrap_or_else(|e| e.into_inner());
    set_hook(|ev| ENABLED.with(|on| if on.get() { TASK.with(|task| task.observe(ev, Ctx::Process)); }));
    let mm = fresh_anon_mm();
    let before = cycle_count();
    let (tx, rx) = mpsc::channel();
    let peer = Arc::clone(&mm);
    std::thread::spawn(move || {
        ENABLED.with(|on| on.set(true));
        let r = first_touch(&peer, BASE);
        ENABLED.with(|on| on.set(false));
        let _ = tx.send(r);
    });
    let r = rx.recv_timeout(DEADLINE);
    assert_eq!(cycle_count(), before, "the fault waited for a mapping semaphore it already held");
    assert_eq!(r, Ok(Ok(())));
}
