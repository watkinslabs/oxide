// KI-2092: heap growth while `TREE` is held charges the allocating memcg. The
// charge path must not re-acquire `TREE` on the CPU that already owns it.

use super::std::sync::mpsc;
use super::std::time::Duration;

use crate::state::TREE;
use crate::tree::{MemoryEvent, MemoryKind, ROOT};

const PAGE_BYTES: u64 = 4096;
const WATCHDOG: Duration = Duration::from_secs(10);

#[test]
fn charging_while_the_hierarchy_lock_is_held_completes() {
    let (tx, rx) = mpsc::channel();
    super::std::thread::spawn(move || {
        let held = {
            let mut t = TREE.lock();
            t.mount_root();
            // Every charge entry point runs with the hierarchy lock owned by
            // this same thread, as a heap grow inside a TREE section does.
            let a = crate::try_charge_memory_atomic(ROOT, MemoryKind::SlabUnreclaimable, PAGE_BYTES);
            crate::uncharge_memory(ROOT, MemoryKind::SlabUnreclaimable, PAGE_BYTES);
            let b = crate::try_charge_memory(ROOT, MemoryKind::Anon, PAGE_BYTES);
            crate::uncharge_memcg(ROOT, PAGE_BYTES);
            let c = crate::try_charge_swap(ROOT, PAGE_BYTES);
            crate::uncharge_swap(ROOT, PAGE_BYTES);
            crate::record_memory_event(ROOT, MemoryEvent::Low);
            drop(t);
            a && b && c
        };
        let _ = tx.send(held);
    });
    assert_eq!(rx.recv_timeout(WATCHDOG), Ok(true), "charge under TREE must complete, not spin on TREE");
}
