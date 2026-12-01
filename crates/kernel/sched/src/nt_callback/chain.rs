//! Synchronous user-mode callback chain (`31fd§1`, `31fd§2`): one level per
//! active callback, newest last. Each level owns the kernel stack its user
//! code enters the kernel on; the waiting frame below it parks its kernel SP
//! in the level until `NtCallbackReturn` resumes it.
use alloc::vec::Vec;

/// Levels one thread may nest (`31fd§2`); the next call is refused.
pub const NT_CALLBACK_DEPTH: usize = 64;

/// What `NtCallbackReturn` hands the waiting call (`31fd§4`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Reply { pub status: u32, pub ret_ptr: u64, pub ret_len: u32 }

/// A kernel stack a level runs on; the allocator's guarded stack in the
/// kernel, a plain address in hosted tests.
pub trait StackTop { fn top(&self) -> *mut u8; }

impl StackTop for crate::kstack::GuardedStack { fn top(&self) -> *mut u8 { crate::kstack::GuardedStack::top(self) } }

/// One active callback. `saved_sp` is written by the arch enter stub before
/// it leaves the waiting stack and read by the resume stub. The chain's
/// storage is reserved whole while empty, so a level's address is fixed
/// while deeper levels are pushed.
pub struct Level<S> {
    pub stack: S,
    pub saved_sp: u64,
    pub reply: Option<Reply>,
    /// Callee-saved SIMD/FP set of the waiting frame, in the layout the arch
    /// FP image owner defines (`31fd§3`).
    pub fp: [u8; super::FP_BYTES],
    /// TEB `ExceptionList` of the waiting frame (`31fd§3`).
    pub exception_list: u64,
}

/// Admission failures; each surfaces as `STATUS_STACK_OVERFLOW` (`31fd§2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refused { Depth, Memory }

pub struct Chain<S> { levels: Vec<Level<S>> }

impl<S: StackTop> Chain<S> {
    /// # C: O(1)
    pub const fn new() -> Self { Self { levels: Vec::new() } }
    /// # C: O(1)
    pub fn depth(&self) -> usize { self.levels.len() }
    /// Admit one more level; the returned pointer stays valid until `pop`.
    /// # C: O(1) amortized
    pub fn push(&mut self, level: Level<S>) -> Result<*mut Level<S>, Refused> {
        if self.levels.len() >= NT_CALLBACK_DEPTH { return Err(Refused::Depth); }
        // Reserve every slot at once while no level address is live; later
        // pushes never reallocate.
        if self.levels.is_empty() && self.levels.try_reserve_exact(NT_CALLBACK_DEPTH).is_err() { return Err(Refused::Memory); }
        self.levels.push(level);
        let at: *mut Level<S> = self.levels.last_mut().map_or(core::ptr::null_mut(), |level| level as *mut Level<S>);
        Ok(at)
    }
    /// The newest level, which `NtCallbackReturn` completes. # C: O(1)
    pub fn newest(&mut self) -> Option<&mut Level<S>> { self.levels.last_mut() }
    /// Remove the newest level once its waiting frame runs again. # C: O(1)
    pub fn pop(&mut self) -> Option<Level<S>> { self.levels.pop() }
    /// Entry top with every level active: the newest stack, else `base`. # C: O(1)
    pub fn entry_top(&self, base: *mut u8) -> *mut u8 { self.levels.last().map_or(base, |level| level.stack.top()) }
    /// Entry top once the newest level completes: the next-newest stack, else
    /// `base`. # C: O(1)
    pub fn entry_top_after_return(&self, base: *mut u8) -> *mut u8 {
        match self.levels.len() { 0 | 1 => base, n => self.levels[n - 2].stack.top() }
    }
    /// Drop every level; the task is off-CPU for good. # C: O(levels)
    pub fn clear(&mut self) -> Vec<Level<S>> { core::mem::take(&mut self.levels) }
}

impl<S: StackTop> Default for Chain<S> { fn default() -> Self { Self::new() } }

#[cfg(test)]
#[path = "tests/chain.rs"]
mod tests;
