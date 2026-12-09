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
    /// Admit one more level on `stack`, built in place in the chain's
    /// storage with no reply and a zeroed FP set; the returned pointer stays
    /// valid until `pop`. Nothing level-sized is built on the caller's stack,
    /// which a waiting frame would keep reserved across the callback.
    /// # C: O(1) amortized
    pub fn push(&mut self, stack: S, exception_list: u64) -> Result<*mut Level<S>, Refused> {
        let len = self.levels.len();
        if len >= NT_CALLBACK_DEPTH { return Err(Refused::Depth); }
        // Reserve every slot at once while no level address is live; later
        // pushes never reallocate.
        if len == 0 && self.levels.try_reserve_exact(NT_CALLBACK_DEPTH).is_err() { return Err(Refused::Memory); }
        if self.levels.capacity() <= len { return Err(Refused::Memory); }
        // SAFETY: `len < capacity` (checked above), so slot `len` is allocated
        // and unused; every field is written before `set_len` publishes it.
        unsafe {
            let at = self.levels.as_mut_ptr().add(len);
            core::ptr::addr_of_mut!((*at).stack).write(stack);
            core::ptr::addr_of_mut!((*at).saved_sp).write(0);
            core::ptr::addr_of_mut!((*at).reply).write(None);
            core::ptr::addr_of_mut!((*at).fp).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*at).exception_list).write(exception_list);
            self.levels.set_len(len + 1);
            Ok(at)
        }
    }
    /// The newest level, which `NtCallbackReturn` completes. # C: O(1)
    pub fn newest(&mut self) -> Option<&mut Level<S>> { self.levels.last_mut() }
    /// Remove the newest level once its waiting frame runs again. # C: O(1)
    pub fn pop(&mut self) -> Option<Level<S>> { self.levels.pop() }
    /// As `pop`, handing back only the level's stack: a waiting frame that
    /// read the level in place keeps no copy of it. # C: O(1)
    pub fn pop_stack(&mut self) -> Option<S> { self.levels.pop().map(|level| level.stack) }
    /// Swap the newest level's stack for `stack`, handing back the old one: a
    /// window-system conversion inside a callback (`31fd§8`). The waiting
    /// frame lives on the older stack, so `saved_sp` is unaffected.
    /// `Err(stack)` with no level active. # C: O(1)
    pub fn replace_newest_stack(&mut self, stack: S) -> Result<S, S> {
        match self.levels.last_mut() { Some(level) => Ok(core::mem::replace(&mut level.stack, stack)), None => Err(stack) }
    }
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
