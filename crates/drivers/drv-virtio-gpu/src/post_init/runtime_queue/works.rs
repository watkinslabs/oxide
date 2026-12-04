//! Per-device work items (the reference driver's embedded `work_struct`s):
//! each queue's worker and its IRQ completion. Scheduling never fails and
//! coalesces while pending, so admission never depends on room in a shared
//! workqueue ring. Items are made once per device key and reused when that
//! key is installed again; one that runs after its device left finds no
//! owner and returns.

use alloc::{boxed::Box, vec::Vec};

use sched::live::workqueue::{StaticWork, WorkFn};
use sync::{Spinlock, TaskList as DriverLockClass};

pub(super) struct QueueWorks {
    key: virtio::VirtioChildDeviceKey,
    pub(super) ctrl: StaticWork,
    pub(super) cursor: StaticWork,
    pub(super) ctrl_done: StaticWork,
    pub(super) cursor_done: StaticWork,
}

static WORKS: Spinlock<Vec<&'static QueueWorks>, DriverLockClass> = Spinlock::new(Vec::new());

/// The work items of `key`, made on its first install. # C: O(devices)
pub(super) fn works_for(key: virtio::VirtioChildDeviceKey, run: [WorkFn; 4]) -> &'static QueueWorks {
    let mut works = WORKS.lock();
    if let Some(found) = works.iter().find(|w| w.key == key) { return found; }
    let arg = key.raw() as usize;
    let made: &'static QueueWorks = Box::leak(Box::new(QueueWorks { key,
        ctrl: StaticWork::new(run[0], arg), cursor: StaticWork::new(run[1], arg),
        ctrl_done: StaticWork::new(run[2], arg), cursor_done: StaticWork::new(run[3], arg) }));
    works.push(made);
    made
}
