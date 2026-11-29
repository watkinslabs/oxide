use super::{SyscallSnapshot, Task};
use crate::SchedClass;
use std::sync::Barrier;

fn entry(n: u32) -> SyscallSnapshot {
    let word = u64::from(n) << 32;
    SyscallSnapshot { nr: n, args: core::array::from_fn(|i| word + i as u64),
        sp: !word, ip: word.rotate_right(5) }
}

#[test]
fn concurrent_procfs_readers_observe_complete_entries() {
    let task = Task::new(318, "snapshot", SchedClass::Normal { weight: 1024 });
    assert_eq!(task.syscall_snapshot(), SyscallSnapshot::default());
    task.record_syscall_snapshot(entry(0));
    let start = Barrier::new(3);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                start.wait();
                loop {
                    let record = task.syscall_snapshot();
                    assert_eq!(record, entry(record.nr));
                    if record.nr == 50_000 { break; }
                }
            });
        }
        start.wait();
        for n in 1..=50_000 { task.record_syscall_snapshot(entry(n)); }
    });
    assert_eq!(task.syscall_snapshot(), entry(50_000));
}
