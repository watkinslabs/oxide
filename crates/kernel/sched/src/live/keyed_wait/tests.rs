use super::*;
use crate::live::runqueue::{self, Runqueue};
use crate::{SchedClass, Task, TaskState};

#[test]
fn finishing_wait_cannot_detach_a_reader_publishing_after_lookup() {
    let _g = crate::tests::common::hosted_global_test_lock();
    let queues = KeyedWaitQueues::new();
    let key = (123usize, false);
    let finishing = queues.queue(key);
    let mut joining = Some(queues.queue(key));
    let reader = Arc::new(Task::new(0x72f5, "reader", SchedClass::Normal { weight: 1024 }));
    let idle = Arc::new(Task::new(0xffff_72f5, "idle", SchedClass::Idle));
    // SAFETY: this hosted test exclusively owns CPU0 until uninstall.
    unsafe { runqueue::install_global(Runqueue::new(0, idle)); }
    let rq = runqueue::global().unwrap();
    // SAFETY: no concurrent switch on the isolated runqueue.
    let _ = unsafe { rq.swap_current(reader.clone()) };
    let publish = |queue: Arc<WaitList>| {
        // SAFETY: single-threaded model of the reader under the rwsem gate.
        unsafe { queue.prepare_to_wait(); }
    };
    // finish_wait runs outside the rwsem gate. A new reader that already
    // selected this queue can publish and drop its Arc just after the scan.
    queues.prune_if_idle(key, &finishing, |queue| {
        let occupied = queue.has_waiters();
        publish(joining.take().unwrap());
        occupied
    });
    if let Some(queue) = joining { publish(queue); }
    drop(finishing);
    let parked = reader.state();
    let waker = Arc::new(Task::new(0x72f6, "writer", SchedClass::Normal { weight: 1024 }));
    // SAFETY: the writer now releases the rwsem on this test CPU.
    let _ = unsafe { rq.swap_current(waker) };
    queues.wake_all(key);
    let after = reader.state();
    reader.set_state(TaskState::Runnable);
    // SAFETY: paired with the isolated install above.
    unsafe { runqueue::uninstall_global(); }
    assert_eq!(parked, TaskState::Sleeping);
    assert_eq!(after, TaskState::Runnable);
    assert!(!queues.has_queue(key));
}
