//! Thread input attachment: which threads share one input record, and so one
//! set of message-time key state and one focus, active and capture window
//! (`input_scope`).
//!
//! Every thread is its own input by default. Attaching moves a thread onto
//! another thread's input; detaching gives it a fresh one again.

use alloc::vec::Vec;
use super::WindowManager;

/// Why an attach or detach request was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachError {
    /// A thread cannot attach to or detach from itself, and a detach of two
    /// threads that do not share an input is refused the same way.
    AccessDenied,
    /// One of the named threads has no queue to attach.
    InvalidParameter,
}

/// Thread-to-input assignment for one desktop.
#[derive(Default)]
pub struct ThreadInputs { links: Vec<(u64, u64)> }

impl ThreadInputs {
    /// # C: O(1)
    pub const fn new() -> Self { Self { links: Vec::new() } }

    /// Input record a thread reads. Unattached threads are their own input.
    /// # C: O(N_links)
    pub fn input_of(&self, tid: u64) -> u64 {
        self.links.iter().find(|(from, _)| *from == tid).map_or(tid, |(_, to)| *to)
    }

    /// # C: O(N_links)
    pub fn attached(&self, tid: u64) -> bool { self.links.iter().any(|(from, _)| *from == tid) }

    /// Move `from` onto `to`'s input, or off it. Threads already sharing an
    /// input are the only ones a detach admits. # C: O(N_links)
    pub fn set(&mut self, from: u64, to: u64, attach: bool, has_queue: impl Fn(u64) -> bool) -> Result<(), AttachError> {
        if from == to { return Err(AttachError::AccessDenied); }
        if attach {
            if !has_queue(from) || !has_queue(to) { return Err(AttachError::InvalidParameter); }
            let target = self.input_of(to);
            let previous = self.input_of(from);
            if previous == target { return Ok(()); }
            self.links.try_reserve(1).map_err(|_| AttachError::InvalidParameter)?;
            // Every thread already on `from`'s input follows it, so an input
            // record never splits behind the moving thread.
            for (_, input) in self.links.iter_mut().filter(|(_, input)| *input == previous) { *input = target; }
            self.links.push((previous, target));
            return Ok(());
        }
        if !has_queue(from) || !has_queue(to) { return Err(AttachError::AccessDenied); }
        if self.input_of(from) != self.input_of(to) { return Err(AttachError::AccessDenied); }
        self.unlink(from);
        Ok(())
    }

    // When the representative leaves, the remaining queues keep the input.
    fn unlink(&mut self, tid: u64) -> Option<u64> {
        self.links.retain(|(source, _)| *source != tid);
        let next = self.links.iter().find(|(_, key)| *key == tid)?.0;
        self.links.retain(|(source, _)| *source != next);
        for (_, key) in &mut self.links {
            if *key == tid { *key = next; }
        }
        Some(next)
    }
}

impl WindowManager {
    /// Whether the thread owns a canonical message queue. # C: O(N_queues)
    pub fn has_thread_queue(&self, tid: u64) -> bool { self.queues.iter().any(|(owner, _)| *owner == tid) }

    /// # C: O(N_links)
    pub fn thread_input(&self, tid: u64) -> u64 { self.inputs.input_of(tid) }

    /// Attach or detach one thread's input. An attach leaves `from`'s old
    /// input behind for `to`'s, whose focus, activation and capture it now
    /// shares; a detach gives `from` a fresh, empty input.
    /// # C: O(N_queues + N_links + N_inputs)
    pub fn attach_thread_input(&mut self, from: u64, to: u64, attach: bool) -> Result<(), AttachError> {
        let previous = self.inputs.input_of(from);
        let queues = &self.queues;
        let has_queue = |tid: u64| queues.iter().any(|(owner, _)| *owner == tid);
        self.inputs.set(from, to, attach, has_queue)?;
        let current = self.inputs.input_of(from);
        if attach && previous != current {
            self.drop_input(previous);
            if self.active_input == previous { self.active_input = current; }
        }
        if !attach && previous == from { self.rename_input(from, self.inputs.input_of(to)); }
        self.enter_input(self.inputs.input_of(self.input_thread));
        Ok(())
    }
    fn rename_input(&mut self, old: u64, new: u64) {
        if self.input_key == old { self.input_key = new; }
        if self.active_input == old { self.active_input = new; }
        for (key, _) in &mut self.parked_inputs {
            if *key == old { *key = new; }
        }
    }

    /// Release the exiting queue's connection before its tid can be reused.
    /// # C: O(N_links + N_inputs)
    pub(super) fn forget_thread_input(&mut self, tid: u64) {
        if let Some(next) = self.inputs.unlink(tid) { self.rename_input(tid, next); }
        else {
            self.drop_input(tid);
            if self.active_input == tid { self.active_input = 0; }
        }
    }
}

#[cfg(test)]
#[path = "tests/thread_input.rs"]
mod tests;
