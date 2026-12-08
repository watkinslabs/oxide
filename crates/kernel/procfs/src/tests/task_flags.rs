use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use sched::{SchedClass, Task};

#[test]
fn pid_stat_kernel_identity_survives_absent_user_mm() {
    let _g = super::registry_guard();
    sched::registry::clear_for_tests();
    let task = Arc::new(Task::new(842, "identity", SchedClass::Normal { weight: 1024 }));
    sched::registry::insert(&task);
    let flags = || {
        let body = crate::pid_stat::body(task.tid, false);
        let text = core::str::from_utf8(&body).unwrap();
        text.split_whitespace().nth(8).unwrap().parse::<u64>().unwrap()
    };
    assert!(task.kernel_thread.load(Ordering::Acquire));
    assert_eq!(flags() & 0x0020_0000, 0x0020_0000);
    task.kernel_thread.store(false, Ordering::Release);
    assert!(task.clone_mm().is_none());
    assert_eq!(flags() & 0x0020_0000, 0, "an exited user task is not a kernel thread");
    sched::registry::clear_for_tests();
}
