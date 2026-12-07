use super::*;
use core::sync::atomic::AtomicUsize;
use std::{sync::Barrier, thread};

struct Item {
    link: Link<Self>,
    index: usize,
}

// SAFETY: this link is a unique, stable field in each Item.
unsafe impl Linked for Item {
    fn link(&self) -> &Link<Self> { &self.link }
    fn finish(_: Arc<Self>) { unreachable!("test items use explicit fallback drain") }
}

#[test]
fn concurrent_final_puts_and_batch_detach_transfer_each_arc_once() {
    const PRODUCERS: usize = 4;
    const ITEMS: usize = 128;
    let list = Deferred::new();
    let start = Barrier::new(PRODUCERS + 1);
    let mut seen = std::vec![false; PRODUCERS * ITEMS];
    let done = AtomicUsize::new(0);
    thread::scope(|scope| {
        for producer in 0..PRODUCERS {
            let (start, list, done) = (&start, &list, &done);
            scope.spawn(move || {
                start.wait();
                for i in 0..ITEMS {
                    list.retire(Arc::new(Item { link: list.new_link(), index: producer * ITEMS + i }));
                }
                done.fetch_add(1, Ordering::Release);
            });
        }
        start.wait();
        let mut visit = |item: Arc<Item>| {
            assert_eq!(Arc::strong_count(&item), 1);
            assert!(!core::mem::replace(&mut seen[item.index], true));
        };
        while done.load(Ordering::Acquire) != PRODUCERS {
            list.drain(&mut visit);
            thread::yield_now();
        }
        list.drain(visit);
    });
    assert!(seen.into_iter().all(|visited| visited));
}
