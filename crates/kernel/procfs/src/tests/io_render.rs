use super::*;
use alloc::sync::Arc;
use sched::{SchedClass, Task};

const W: u32 = 1024;

/// A process whose only writer is a second thread, which then exits: the tgid
/// file still reports its bytes and calls, the leader's tid file does not.
#[test]
fn tgid_io_sums_every_thread_including_exited_ones() {
    let leader = Arc::new(Task::new(8301, "lead", SchedClass::Normal { weight: W }));
    let mut worker = Task::new(8302, "render", SchedClass::Normal { weight: W });
    worker.join_thread_group(Arc::clone(&leader.thread_group));
    let worker = Arc::new(worker);
    leader.account_read_result(10);
    worker.account_write_result(4_096_000);
    worker.account_write_result(4_096_000);
    assert_eq!(io_for(&worker, false).wchar, 8_192_000);
    drop(worker);
    let whole = io_for(&leader, true);
    assert_eq!((whole.rchar, whole.wchar, whole.syscr, whole.syscw), (10, 8_192_000, 1, 2));
    let own = io_for(&leader, false);
    assert_eq!((own.rchar, own.wchar, own.syscr, own.syscw), (10, 0, 1, 0));
}

#[test]
fn body_is_the_seven_linux_lines() {
    let a = IoAcct { rchar: 1, wchar: 2, syscr: 3, syscw: 4, read_bytes: 5, write_bytes: 6, cancelled_write_bytes: 7 };
    assert_eq!(render(&a), b"rchar: 1\nwchar: 2\nsyscr: 3\nsyscw: 4\nread_bytes: 5\nwrite_bytes: 6\ncancelled_write_bytes: 7\n");
}
