//! System processes and the object-server shutdown (`31fl§6`). A process the
//! service manager or a service host marks as system stays attached to its
//! desktop but counts neither as a desktop user nor as a user process, and
//! holds the one shutdown event every system process of this server
//! generation shares. Once no user process remains for the grace period the
//! event is signalled, ending the generation; the next marking starts a new
//! one with a fresh event.
use alloc::sync::Arc;
use sync::{Spinlock, TaskList as TaskListClass};
use crate::thread_group::ThreadGroup;
use super::NtObject;

/// Shutdown state of the current server generation.
pub struct Shutdown {
    /// The generation's event; `None` until a process is marked system.
    event: Option<Arc<NtObject>>,
    /// Armed shutdown generation; zero when none is pending.
    armed: u64,
    generation: u64,
}

impl Shutdown {
    /// No event, nothing armed. # C: O(1)
    pub const fn new() -> Self { Self { event: None, armed: 0, generation: 0 } }
    /// The generation's event, when one exists. # C: O(1)
    pub fn current(&self) -> Option<Arc<NtObject>> { self.event.clone() }
    /// The generation's event, `made` when absent. # C: O(1)
    pub fn event(&mut self, made: Arc<NtObject>) -> Arc<NtObject> { Arc::clone(self.event.get_or_insert(made)) }
    /// A user process ended or a process was newly marked system, leaving
    /// `users` user processes running. With none left and a system process
    /// holding the event, arms and answers a new shutdown generation, which
    /// supersedes any armed one; a running user disarms. # C: O(1)
    pub fn user_left(&mut self, users: usize) -> Option<u64> {
        if users != 0 { self.armed = 0; return None; }
        self.event.as_ref()?;
        self.generation = self.generation.wrapping_add(1).max(1);
        self.armed = self.generation;
        Some(self.armed)
    }
    /// Shutdown `generation` could not be timed: disarm it. # C: O(1)
    pub fn disarm(&mut self, generation: u64) { if self.armed == generation { self.armed = 0; } }
    /// The grace of shutdown `generation` ended with `users` user processes
    /// running. Answers the event to signal, ending the generation, when that
    /// shutdown is still armed and no user process is running. # C: O(1)
    pub fn due(&mut self, generation: u64, users: usize) -> Option<Arc<NtObject>> {
        if generation == 0 || self.armed != generation { return None; }
        self.armed = 0;
        if users != 0 { return None; }
        self.event.take()
    }
}

impl Default for Shutdown { fn default() -> Self { Self::new() } }

static SHUTDOWN: Spinlock<Shutdown, TaskListClass> = Spinlock::new(Shutdown::new());

/// The current generation's shutdown event, created on first use: a
/// manual-reset event, initially clear. The namespace lock is never taken
/// under the shutdown lock; a racing creator's event loses. # C: O(1)
pub fn shutdown_event() -> Arc<NtObject> {
    if let Some(event) = SHUTDOWN.lock().current() { return event; }
    let made = NtObject::new_event(super::namespace::next_object_id(), true, false);
    SHUTDOWN.lock().event(made)
}

/// See [`Shutdown::user_left`]. # C: O(1)
pub fn shutdown_after_user_left(users: usize) -> Option<u64> { SHUTDOWN.lock().user_left(users) }

/// See [`Shutdown::disarm`]. # C: O(1)
pub fn shutdown_disarm(generation: u64) { SHUTDOWN.lock().disarm(generation) }

/// See [`Shutdown::due`]. # C: O(1)
pub fn shutdown_due(generation: u64, users: usize) -> Option<Arc<NtObject>> { SHUTDOWN.lock().due(generation, users) }

/// What marking one process did.
pub enum Marking {
    /// Already a system process: nothing changed.
    Already,
    /// Newly marked; `released` is the desktop whose user it released, for
    /// the desktop close (`None` when unattached).
    Marked { released: Option<Arc<NtObject>> },
}

/// Mark `group` a system process. # C: O(1); # Ctx: no membership lock held
pub fn make_system(group: &ThreadGroup) -> Marking { group.nt_default_desktop.lock().make_system() }

/// Whether `group` was marked a system process. # C: O(1)
pub fn is_system(group: &ThreadGroup) -> bool { group.nt_default_desktop.lock().is_system() }

/// Whether `group`, an NT process when `nt`, counts as a user process: a
/// live thread remains and it was never marked system. # C: O(1)
pub fn is_user_process(group: &ThreadGroup, nt: bool) -> bool {
    nt && !group.nt_process_done.is_complete() && !is_system(group)
}

#[cfg(test)]
#[path = "system_process_tests.rs"]
mod tests;
