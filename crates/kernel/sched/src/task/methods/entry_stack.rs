// Replacing the stack a running entry uses at a syscall boundary: the
// window-system conversion (`31fd§8`). Size policy is `kstack::StackSize`.

use core::sync::atomic::Ordering;

use crate::kstack::{GuardedStack, StackSize};
use super::super::Task;

impl Task {
    /// Size class of the stack the current (and next) user entry lands on.
    /// # C: O(1)
    pub fn entry_stack_size(&self) -> StackSize {
        let top = self.entry_top.load(Ordering::Acquire) as u64;
        if top == 0 { return StackSize::Thread; }
        crate::kstack::span_of(top - 1).map_or(StackSize::Thread, |span| {
            if (span.stack_hi - span.stack_lo) as usize == StackSize::Large.bytes() { StackSize::Large } else { StackSize::Thread }
        })
    }

    /// Charge `new`'s growth over the base stack it will replace to the
    /// memcg that owns this task's kernel stack. A callback level's stack is
    /// not charged (levels never are), so only a base replacement charges.
    /// # C: O(depth · subtree); # Ctx: process context, IRQs on
    pub fn charge_entry_stack_growth(&self, new: &GuardedStack) -> bool {
        if self.nt_user_callbacks.lock().depth() != 0 { return true; }
        let old = self.stack.lock().as_ref().map_or(0, |s| s.len()) as u64;
        let delta = (new.len() as u64).saturating_sub(old);
        let cgid = self.kernel_stack_memcg.load(Ordering::Acquire);
        if delta == 0 || cgid == cgroup::NO_MEMCG || !cgroup::is_mounted() { return true; }
        if !cgroup::try_charge_memory(cgid, cgroup::MemoryKind::KernelStack, delta) { return false; }
        self.kernel_stack_charge_bytes.fetch_add(delta, Ordering::AcqRel);
        true
    }

    /// Make `new` the stack the current entry runs on: copy the top
    /// `frame_bytes` (the entry's user-register frame) from the current
    /// entry stack to `new`'s top, install `new` where the old one was (the
    /// base stack, else the newest callback level) and publish it as
    /// `entry_top`. The old stack is still the RUNNING stack, so it is parked
    /// in `retired_stack` until `reap_retired_stack` runs on `new`.
    /// Returns `new`'s frame address; the caller publishes the new top and
    /// restarts the entry on that frame without returning here.
    /// # SAFETY: current task, at a syscall boundary with nothing owned on
    /// the stack above this call, IRQs masked until the restart.
    /// # C: O(frame_bytes)
    pub unsafe fn replace_entry_stack(&self, mut new: GuardedStack, frame_bytes: usize) -> *mut u8 {
        let old_top = self.entry_top.load(Ordering::Acquire);
        let new_top = new.top();
        let frame = new_top.wrapping_sub(frame_bytes);
        // SAFETY: both ranges are the top `frame_bytes` of mapped stacks this
        // task owns; `new` is not yet in use and cannot overlap the old one.
        unsafe { core::ptr::copy_nonoverlapping(old_top.wrapping_sub(frame_bytes), frame, frame_bytes); }
        let old = {
            let mut chain = self.nt_user_callbacks.lock();
            match chain.replace_newest_stack(new) {
                Ok(old) => old,
                Err(base) => {
                    new = base;
                    super::lifecycle::fill_debug_guard(&mut new);
                    crate::kstack::note_owner(new_top, self.tid);
                    self.kernel_stack.store(new_top, Ordering::Release);
                    let old = self.stack.lock().replace(new);
                    match old { Some(old) => old, None => { self.entry_top.store(new_top, Ordering::Release); return frame; } }
                }
            }
        };
        self.entry_top.store(new_top, Ordering::Release);
        let stale = self.retired_stack.lock().replace(old);
        // A stale retired stack is one this task already left.
        drop(stale);
        frame
    }

    /// Free the stack a conversion replaced, once running on its successor.
    /// # C: O(stack pages); # Ctx: current task, IRQs on
    pub fn reap_retired_stack(&self) {
        let retired = self.retired_stack.lock().take();
        if let Some(stack) = retired { crate::kstack::record_task_usage(&stack); }
    }
}
