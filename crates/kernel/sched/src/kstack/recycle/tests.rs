use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use core::cell::RefCell;

use sync::{KStack as KStackLock, Spinlock};

use super::{next_slot, Recycler, PURGE_BATCH};

/// Two CPUs' cached translations, slot -> backing frame generation. The
/// page tables hold the live mapping; a CPU reads through its TLB first.
struct Machine { tables: BTreeMap<u32, u64>, tlb: [BTreeMap<u32, u64>; 2], next_frame: u64 }

impl Machine {
    fn map(&mut self, slot: u32) -> u64 { self.next_frame += 1; self.tables.insert(slot, self.next_frame); self.next_frame }
    fn touch(&mut self, cpu: usize, slot: u32) -> Option<u64> {
        if let Some(&frame) = self.tlb[cpu].get(&slot) { return Some(frame); }
        let frame = *self.tables.get(&slot)?;
        self.tlb[cpu].insert(slot, frame);
        Some(frame)
    }
    /// Unmap with the freeing CPU's local invalidate only.
    fn unmap_local(&mut self, cpu: usize, slot: u32) { self.tables.remove(&slot); self.tlb[cpu].remove(&slot); }
}

/// A stack freed on CPU 0 after CPU 1 ran on it, then reallocated: CPU 1
/// must see the NEW stack's frames, never the dead owner's (a new kthread
/// otherwise starts from the dead stack's bytes and jumps into data).
#[test]
fn reused_stack_slot_is_flushed_on_every_cpu_first() {
    let m = RefCell::new(Machine { tables: BTreeMap::new(), tlb: [BTreeMap::new(), BTreeMap::new()], next_frame: 0 });
    let rec = Box::new(Spinlock::<Recycler, KStackLock>::new(Recycler::new()));
    let fresh = RefCell::new(1u32..=1);
    let flush = |slots: &[u32]| {
        let mut m = m.borrow_mut();
        for s in slots { for tlb in m.tlb.iter_mut() { tlb.remove(s); } }
    };
    let alloc = || next_slot(&rec, || fresh.borrow().clone().next().is_some(), || fresh.borrow_mut().next(), flush);

    let old = alloc().unwrap();
    m.borrow_mut().map(old);
    let stale = m.borrow_mut().touch(1, old).unwrap();
    m.borrow_mut().unmap_local(0, old);
    rec.lock().release(old);

    let new = alloc().expect("the freed slot is reusable once purged");
    assert_eq!(new, old, "window exhausted: the freed slot is the only one left");
    let frame = m.borrow_mut().map(new);
    assert_ne!(frame, stale);
    assert_eq!(m.borrow_mut().touch(1, new), Some(frame), "CPU 1 still translates the reused slot to the dead stack");
}

#[test]
fn freed_slots_wait_for_a_full_batch_while_fresh_slots_remain() {
    let mut rec = Box::new(Recycler::new());
    for slot in 1..PURGE_BATCH as u32 { rec.release(slot); }
    assert!(matches!(rec.take(true), super::Take::Fresh));
    rec.release(PURGE_BATCH as u32);
    let super::Take::Purge(_, n) = rec.take(true) else { panic!("a full lazy batch purges") };
    assert_eq!(n, PURGE_BATCH);
    assert!(matches!(rec.take(false), super::Take::Exhausted));
}
