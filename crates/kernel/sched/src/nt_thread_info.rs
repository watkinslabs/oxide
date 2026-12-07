// Native NT per-thread metadata owned by the Linux-shaped task descriptor.
// The UTF-16 value is canonical; Linux comm is only a bounded diagnostic view.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use sync::{Spinlock, TaskList as TaskListClass};

use crate::Task;

/// Native NT state whose lifetime is exactly the lifetime of one scheduler task.
pub struct State {
    description: Spinlock<Vec<u16>, TaskListClass>,
    debugger_hidden: AtomicBool,
    /// Created to run on while its process is frozen: process-wide
    /// suspension does not reach it.
    bypass_process_suspend: AtomicBool,
    /// Window-procedure and hook callbacks this thread is nested in; only
    /// the thread itself changes them.
    winproc_depth: AtomicU32,
    hook_depth: AtomicU32,
}

impl State {
    /// Create the default native thread state. # C: O(1)
    pub fn new() -> Self {
        Self { description: Spinlock::new(Vec::new()), debugger_hidden: AtomicBool::new(false), bypass_process_suspend: AtomicBool::new(false),
            winproc_depth: AtomicU32::new(0), hook_depth: AtomicU32::new(0) }
    }

    /// Snapshot the canonical UTF-16 thread description. # C: O(description units)
    pub fn description(&self) -> Vec<u16> { self.description.lock().clone() }

    /// Replace the canonical UTF-16 thread description. # C: O(description units)
    pub fn replace_description(&self, description: &[u16]) {
        *self.description.lock() = description.to_vec();
    }

    /// Set the one-way NT debugger-hidden state. # C: O(1)
    pub fn hide_from_debugger(&self) { self.debugger_hidden.store(true, Ordering::Release); }

    /// Read the NT debugger-hidden state. # C: O(1)
    pub fn debugger_hidden(&self) -> bool { self.debugger_hidden.load(Ordering::Acquire) }

    /// Exempt the thread from process-wide suspension; set once, before
    /// the thread is published. # C: O(1)
    pub fn bypass_process_suspend(&self) { self.bypass_process_suspend.store(true, Ordering::Release); }

    /// Whether process-wide suspension passes this thread by. # C: O(1)
    pub fn bypasses_process_suspend(&self) -> bool { self.bypass_process_suspend.load(Ordering::Acquire) }

    /// Nested window-procedure callback counter. # C: O(1)
    pub fn winproc_depth(&self) -> &AtomicU32 { &self.winproc_depth }

    /// Nested hook callback counter. # C: O(1)
    pub fn hook_depth(&self) -> &AtomicU32 { &self.hook_depth }
}

impl Default for State {
    fn default() -> Self { Self::new() }
}

impl Task {
    /// NT priority state of this task, as the scheduler last published it.
    /// # C: O(1)
    pub fn nt_sched_snapshot(&self) -> crate::nt::NtSchedSnapshot { self.sched.nt_snapshot() }

    /// Native current priority: the level as raised for the process's first
    /// thread (`13a§8`). # C: O(threads)
    pub fn nt_current_priority(&self) -> u8 {
        let first = self.thread_group.with_nt_sched(|process| process.is_first_thread(self));
        self.sched.nt_snapshot().current_priority(first)
    }

    /// Update NT name and its lossy Linux diagnostic projection atomically by owner.
    /// # C: O(description units)
    pub fn set_nt_description(&self, description: &[u16]) {
        self.nt_thread_info.replace_description(description);
        let projection = String::from_utf16_lossy(description);
        self.set_comm_raw(projection.as_bytes());
    }
}

#[cfg(test)]
#[path = "nt_thread_info/tests.rs"]
mod tests;
