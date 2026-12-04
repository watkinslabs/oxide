//! System processes (`31fl§6`, `31gi§8`). A process the service manager or a
//! service host marks as system stays attached to its desktop but counts as
//! no desktop user, and holds the one shutdown event every system process
//! shares. The object server is the machine's: its system processes run for
//! the machine's lifetime, so no process exit arms a shutdown and the event
//! stays clear until machine shutdown signals it.
use alloc::sync::Arc;
use sync::{Spinlock, TaskList as TaskListClass};
use crate::thread_group::ThreadGroup;
use super::NtObject;

static SHUTDOWN_EVENT: Spinlock<Option<Arc<NtObject>>, TaskListClass> = Spinlock::new(None);

/// The machine's shutdown event, created on first use: a manual-reset
/// event, initially clear. The namespace lock is never taken under the
/// event lock; a racing creator's event loses. # C: O(1)
pub fn shutdown_event() -> Arc<NtObject> {
    if let Some(event) = SHUTDOWN_EVENT.lock().clone() { return event; }
    let made = NtObject::new_event(super::namespace::next_object_id(), true, false);
    Arc::clone(SHUTDOWN_EVENT.lock().get_or_insert(made))
}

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

#[cfg(test)]
#[path = "system_process_tests.rs"]
mod tests;
