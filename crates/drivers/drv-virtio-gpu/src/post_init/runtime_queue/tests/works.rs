//! Admission against a saturated shared workqueue: the queue's worker is an
//! embedded, never-failing work item, so a full per-CPU work ring can delay
//! the worker but never refuse the commands (a refused 3D stream or resource
//! create is lost to the client).

use sched::live::workqueue::{completed_on, drain_hosted, pending_on, queue_work_on, WORK_CAPACITY};

use super::RuntimeCmd;
use super::worker::{enqueue_ctrl, enqueue_cursor, enqueue_release, finish, install};

/// Hosted callers run on CPU 0 (`queue_work`'s placement).
const CPU: usize = 0;
const KEY: u32 = 0x00ab_0000;

fn noop(_arg: usize) {}

#[test]
fn admission_never_depends_on_room_in_the_shared_workqueue() {
    let key = virtio::VirtioChildDeviceKey::from_raw(KEY);
    assert!(install(key));
    while queue_work_on(CPU, noop, 0) {}
    assert_eq!(pending_on(CPU), WORK_CAPACITY);
    let done = completed_on(CPU);

    assert!(enqueue_ctrl(key, &[RuntimeCmd::Flush { res_id: 1, x: 0, y: 0, w: 1, h: 1 }]),
        "a full work ring refused a control command");
    assert!(enqueue_cursor(key, &[RuntimeCmd::MoveCursor { x: 1, y: 1 }]), "a full work ring refused a cursor move");
    assert!(enqueue_release(key, &[RuntimeCmd::ContextDestroy { context_id: 5 }], None));

    // SAFETY: hosted test owns CPU 0's pool for this drain; no lock held.
    unsafe { drain_hosted(CPU); }
    assert!(completed_on(CPU) - done > WORK_CAPACITY as u64, "the queue workers never ran");
    finish(key, true);
}
