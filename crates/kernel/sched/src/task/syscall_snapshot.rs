//! Last architectural syscall entry retained for remote procfs readers.

use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};
use super::Task;

/// The last syscall entry saved for `/proc/<pid>/syscall`. The snapshot is
/// replaced at entry and remains readable after the task blocks or is
/// descheduled, matching Linux's `task_current_syscall` source. # C: O(1)
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyscallSnapshot {
    pub nr: u32,
    pub args: [u64; 6],
    pub sp: u64,
    pub ip: u64,
}

pub(crate) struct EntrySnapshot {
    sequence: AtomicU64,
    nr: AtomicU32,
    args: [AtomicU64; 6],
    sp: AtomicU64,
    ip: AtomicU64,
}

impl EntrySnapshot {
    pub(crate) const fn new() -> Self {
        Self { sequence: AtomicU64::new(0), nr: AtomicU32::new(0),
            args: [const { AtomicU64::new(0) }; 6], sp: AtomicU64::new(0), ip: AtomicU64::new(0) }
    }
}

impl Task {
    /// Publish before enabling IRQs on the current task's syscall entry.
    /// Its own syscall entry is the only writer to this task's record. # C: O(1)
    pub fn record_syscall_snapshot(&self, entry: SyscallSnapshot) {
        let slot = &self.syscall_snapshot;
        let seq = slot.sequence.load(Ordering::Relaxed);
        slot.sequence.store(seq.wrapping_add(1), Ordering::Relaxed);
        // A reader of any new field must see the odd publication on validation.
        fence(Ordering::Release);
        slot.nr.store(entry.nr, Ordering::Relaxed);
        for (dst, value) in slot.args.iter().zip(entry.args) { dst.store(value, Ordering::Relaxed); }
        slot.sp.store(entry.sp, Ordering::Relaxed);
        slot.ip.store(entry.ip, Ordering::Relaxed);
        slot.sequence.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// Read one coherent syscall entry without borrowing a remote stack.
    /// # C: O(1) per attempt
    pub fn syscall_snapshot(&self) -> SyscallSnapshot {
        let slot = &self.syscall_snapshot;
        loop {
            let seq = slot.sequence.load(Ordering::Acquire);
            if seq & 1 != 0 { core::hint::spin_loop(); continue; }
            let entry = SyscallSnapshot { nr: slot.nr.load(Ordering::Relaxed),
                args: core::array::from_fn(|i| slot.args[i].load(Ordering::Relaxed)),
                sp: slot.sp.load(Ordering::Relaxed), ip: slot.ip.load(Ordering::Relaxed) };
            fence(Ordering::Acquire);
            if slot.sequence.load(Ordering::Relaxed) == seq { return entry; }
        }
    }
}

#[cfg(test)]
#[path = "syscall_snapshot/tests/publication.rs"]
mod tests;
