//! Desktop membership selects the display connection that serves a process.
//!
//! The connection belongs to the desktop, not to the process that bound it:
//! every process attached to a desktop draws on the same display, and a child
//! created by an NT process joins its parent's desktop at creation (default
//! membership, never names). No second registry: the answer is derived from
//! the bound connections and canonical process desktop membership.
use alloc::sync::Arc;
use sched::{nt_object::NtObject, thread_group::ThreadGroup};

/// Process default desktop: installed at creation, inherited by children. # C: O(1)
pub(crate) fn desktop_of(group: &ThreadGroup) -> Option<Arc<NtObject>> { group.nt_default_desktop.lock().object() }

/// The connection a process bound itself, else the one bound by a member of
/// the desktop it is attached to. A process with no desktop shares nothing.
/// Caller holds no connection-registry lock: each owner's membership lock is
/// taken and released in turn, never nested.
/// # C: O(candidates)
pub(crate) fn serving<'a, T>(candidates: &'a [T], group: &Arc<ThreadGroup>,
    owner: impl Fn(&T) -> Option<Arc<ThreadGroup>>) -> Option<&'a T> {
    if let Some(own) = candidates.iter().find(|c| owner(c).is_some_and(|o| Arc::ptr_eq(&o, group))) { return Some(own); }
    let desktop = desktop_of(group)?;
    candidates.iter().find(|c| owner(c).and_then(|o| desktop_of(&o)).is_some_and(|d| Arc::ptr_eq(&d, &desktop)))
}

/// Which process an inbound desktop record belongs to: the process holding
/// the named window when the same connection serves it, the connection's
/// owner when no process holds it, and nobody when a process outside this
/// connection's desktop holds it. # C: O(1) plus `serves`
pub(crate) fn event_target(owner: &Arc<ThreadGroup>, holder: Option<Arc<ThreadGroup>>,
    serves: impl FnOnce(&Arc<ThreadGroup>) -> bool) -> Option<Arc<ThreadGroup>> {
    match holder {
        None => Some(Arc::clone(owner)),
        Some(holder) if Arc::ptr_eq(&holder, owner) || serves(&holder) => Some(holder),
        Some(_) => None,
    }
}
