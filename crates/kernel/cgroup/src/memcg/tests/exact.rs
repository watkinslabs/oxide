// Concurrent charge/uncharge against one hierarchy: the page-counter owner
// must end exact at every level with no lock, and a hard limit must never be
// exceeded by a committed charge.

use alloc::sync::Arc;
use super::std::thread;

use crate::memcg::MemCg;
use crate::tree::{MemoryCharge, MemoryKind};

const THREADS: usize = 8;
const ROUNDS: u64 = 20_000;
const UNIT: u64 = 4096;
const KINDS: [MemoryKind; 3] = [MemoryKind::Anon, MemoryKind::File, MemoryKind::SlabUnreclaimable];

fn hierarchy() -> (Arc<MemCg>, Arc<MemCg>, Arc<MemCg>) {
    let root = Arc::new(MemCg::new(1, None, true));
    let parent = Arc::new(MemCg::new(2, Some(Arc::clone(&root)), true));
    let child = Arc::new(MemCg::new(3, Some(Arc::clone(&parent)), true));
    (root, parent, child)
}

#[test]
fn concurrent_charge_and_uncharge_stay_exact() {
    let (root, parent, child) = hierarchy();
    let workers: alloc::vec::Vec<_> = (0..THREADS).map(|i| {
        let target = if i % 2 == 0 { Arc::clone(&child) } else { Arc::clone(&parent) };
        thread::spawn(move || {
            let kind = KINDS[i % KINDS.len()];
            for _ in 0..ROUNDS {
                assert!(matches!(target.try_charge(kind, UNIT), MemoryCharge::Charged { .. }));
                assert!(matches!(target.try_charge(kind, UNIT), MemoryCharge::Charged { .. }));
                target.uncharge(kind, UNIT);
            }
        })
    }).collect();
    for w in workers { w.join().unwrap(); }
    let per_thread = ROUNDS * UNIT;
    let on_child = (THREADS as u64).div_ceil(2) * per_thread;
    let on_parent = (THREADS as u64 / 2) * per_thread;
    assert_eq!(child.usage(), on_child);
    assert_eq!(parent.usage(), on_child + on_parent, "parent usage is hierarchical");
    assert_eq!(root.usage(), on_child + on_parent);
    assert_eq!(child.local_stats().total(), on_child);
    assert_eq!(parent.local_stats().total(), on_parent);
}

#[test]
fn concurrent_charges_never_commit_past_the_limit() {
    const LIMIT_UNITS: u64 = 16;
    let (root, parent, child) = hierarchy();
    parent.set_max(Some(LIMIT_UNITS * UNIT));
    let workers: alloc::vec::Vec<_> = (0..THREADS).map(|_| {
        let c = Arc::clone(&child);
        thread::spawn(move || {
            let mut held = 0u64;
            for _ in 0..ROUNDS {
                match c.try_charge(MemoryKind::Anon, UNIT) {
                    MemoryCharge::Charged { .. } => held += 1,
                    MemoryCharge::Max { limit_cgid } => assert_eq!(limit_cgid, 2),
                    MemoryCharge::Offline => unreachable!(),
                }
                if held > 4 { c.uncharge(MemoryKind::Anon, UNIT); held -= 1; }
            }
            held
        })
    }).collect();
    let held: u64 = workers.into_iter().map(|w| w.join().unwrap()).sum();
    assert!(held <= LIMIT_UNITS);
    assert_eq!(child.usage(), held * UNIT);
    assert_eq!(parent.usage(), held * UNIT);
    assert_eq!(root.usage(), held * UNIT);
    assert!(parent.local_events().max > 0, "the limiting cgroup records max");
}

#[test]
fn offline_counter_refuses_new_charges_and_removal_with_charges() {
    let (root, _parent, child) = hierarchy();
    assert!(matches!(child.try_charge(MemoryKind::Anon, UNIT), MemoryCharge::Charged { .. }));
    assert!(!child.set_offline(), "a charged cgroup stays online");
    child.uncharge(MemoryKind::Anon, UNIT);
    assert!(child.set_offline());
    assert_eq!(child.try_charge(MemoryKind::Anon, UNIT), MemoryCharge::Offline);
    assert_eq!(root.usage(), 0, "a refused charge leaves no ancestor residue");
}
