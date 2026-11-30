//! A synchronous kernel fault can sleep and resume on another CPU. Keep its
//! recursion record with the task until this invocation returns. User faults
//! start outside the kernel stack and do not participate.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

const DEPTH: usize = 4;
const EMPTY: u64 = 0;
const RESERVED: u64 = 1;

struct Record {
    sp: AtomicU64,
    key: AtomicU64,
}

/// Embedded in the task. A guard pins the task while a resolver may sleep.
pub struct FaultState {
    records: [Record; DEPTH],
}

impl FaultState {
    /// # C: O(DEPTH)
    pub const fn new() -> Self {
        Self { records: [const { Record { sp: AtomicU64::new(EMPTY), key: AtomicU64::new(0) } }; DEPTH] }
    }

    fn claim(&self, key: u64, sp: u64) -> Result<usize, Runaway> {
        for record in &self.records {
            let outer = record.sp.load(Ordering::Acquire);
            if outer > sp && outer - sp < crate::KERNEL_STACK_BYTES as u64
                && record.key.load(Ordering::Relaxed) == key {
                return Err(Runaway);
            }
        }
        for (i, record) in self.records.iter().enumerate() {
            if record.sp.compare_exchange(EMPTY, RESERVED, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                record.key.store(key, Ordering::Relaxed);
                record.sp.store(sp, Ordering::Release);
                return Ok(i);
            }
        }
        Err(Runaway)
    }
}

pub type TaskOwner = Arc<dyn AsRef<FaultState> + Send + Sync>;
type Current = fn() -> Option<TaskOwner>;
static CURRENT: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static BOOT: [FaultState; crate::MAX_CPUS] = [const { FaultState::new() }; crate::MAX_CPUS];

/// Register the scheduler's pinned current-task lookup. # C: O(1)
pub fn set_current_owner(current: Current) { CURRENT.store(current as *mut (), Ordering::Release); }

enum Owner {
    Task(TaskOwner),
    Boot(&'static FaultState),
}

impl Owner {
    fn state(&self) -> &FaultState {
        match self { Self::Task(task) => task.as_ref().as_ref(), Self::Boot(state) => state }
    }

    fn enter(self, key: u64, sp: u64) -> Result<Guard, Runaway> {
        let index = self.state().claim(key, sp)?;
        Ok(Guard { owner: self, index })
    }
}

#[derive(Debug)]
pub struct Runaway;

/// Retire only the record owned by this invocation, including on early return.
pub struct Guard {
    owner: Owner,
    index: usize,
}
impl Drop for Guard {
    fn drop(&mut self) { self.owner.state().records[self.index].sp.store(EMPTY, Ordering::Release); }
}

/// Use the CPU's boot record only when there is no scheduled task on that CPU.
/// # C: O(DEPTH)
pub fn enter(boot_cpu: fn() -> usize, key: u64, sp: u64) -> Result<Guard, Runaway> {
    let ptr = CURRENT.load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: set_current_owner publishes only static functions of this type.
        let current = unsafe { core::mem::transmute::<*mut (), Current>(ptr) };
        if let Some(task) = current() { return Owner::Task(task).enter(key, sp); }
    }
    Owner::Boot(&BOOT[boot_cpu() % BOOT.len()]).enter(key, sp)
}

#[cfg(test)] mod tests;
