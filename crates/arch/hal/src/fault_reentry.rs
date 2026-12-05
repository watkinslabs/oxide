//! A synchronous kernel fault can sleep and resume on another CPU. Keep its
//! recursion record with the task until this invocation returns. User faults
//! start outside the kernel stack and do not participate.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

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
    usercopy_atomic: AtomicU32,
}

impl FaultState {
    /// # C: O(DEPTH)
    pub const fn new() -> Self {
        Self {
            records: [const { Record { sp: AtomicU64::new(EMPTY), key: AtomicU64::new(0) } }; DEPTH],
            usercopy_atomic: AtomicU32::new(0),
        }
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

    fn disable_usercopy_faults(self) -> UsercopyAtomicGuard {
        self.state().usercopy_atomic.fetch_add(1, Ordering::Relaxed);
        UsercopyAtomicGuard { owner: self }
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

/// Pins the current fault owner while demand-fault resolution is disabled for
/// an exception-table usercopy. Nesting is counted on the task because a
/// synchronous fault may sleep and resume on another CPU outside this scope.
pub struct UsercopyAtomicGuard { owner: Owner }

impl Drop for UsercopyAtomicGuard {
    fn drop(&mut self) {
        let old = self.owner.state().usercopy_atomic.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(old != 0, "usercopy atomic nesting underflow");
    }
}

fn current_owner(boot_cpu: fn() -> usize) -> Owner {
    let ptr = CURRENT.load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: set_current_owner publishes only static functions of this type.
        let current = unsafe { core::mem::transmute::<*mut (), Current>(ptr) };
        if let Some(task) = current() { return Owner::Task(task); }
    }
    Owner::Boot(&BOOT[boot_cpu() % BOOT.len()])
}

/// Make exception-table user access non-faulting until the guard is dropped.
/// # C: O(1)
pub fn disable_usercopy_faults(boot_cpu: fn() -> usize) -> UsercopyAtomicGuard {
    current_owner(boot_cpu).disable_usercopy_faults()
}

/// Whether the current kernel-mode user access must take its exception-table
/// fixup without entering the address-space resolver. # C: O(1)
pub fn usercopy_faults_disabled(boot_cpu: fn() -> usize) -> bool {
    current_owner(boot_cpu).state().usercopy_atomic.load(Ordering::Relaxed) != 0
}

/// Use the CPU's boot record only when there is no scheduled task on that CPU.
/// # C: O(DEPTH)
pub fn enter(boot_cpu: fn() -> usize, key: u64, sp: u64) -> Result<Guard, Runaway> {
    current_owner(boot_cpu).enter(key, sp)
}

#[cfg(test)] mod tests;
