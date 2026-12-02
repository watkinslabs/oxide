//! Desktop membership owns the display connections and decides which one
//! serves a process.
//!
//! A connection belongs to the desktop, not to the process that bound it:
//! every process attached to a desktop draws on the same display, a child
//! created by an NT process joins its parent's desktop at creation (default
//! membership, never names), and the display stays while any process remains
//! attached. The binder's final detach hands its connection to the desktop it
//! leaves; the desktop's last detach retires it. Attachment is counted by the
//! canonical process default desktop (`ProcessDesktop`); this registry keeps
//! no second count.
use alloc::{sync::Arc, vec::Vec};
use sched::{nt_object::NtObject, thread_group::ThreadGroup};
use sync::{Spinlock, TaskList};
use super::TransportError;

/// Process default desktop: installed at creation, inherited by children. # C: O(1)
pub(crate) fn desktop_of(group: &ThreadGroup) -> Option<Arc<NtObject>> { group.nt_default_desktop.lock().object() }

/// A bound display connection as the desktop registry sees it.
pub(crate) trait Connection {
    /// The binder, while its group exists. # C: O(1)
    fn owner(&self) -> Option<Arc<ThreadGroup>>;
    /// Canonical group identity of the binder; numeric PID reuse never matches. # C: O(1)
    fn belongs_to(&self, group: &Arc<ThreadGroup>) -> bool;
}

/// One connection and, once its binder has detached, the desktop it serves.
struct Entry<T> { conn: Arc<T>, left: Option<Arc<NtObject>> }
impl<T> Clone for Entry<T> { fn clone(&self) -> Self { Self { conn: self.conn.clone(), left: self.left.clone() } } }
impl<T: Connection> Entry<T> {
    /// The binder's desktop while it is attached, then the one it left.
    /// Takes membership locks: never under the registry lock. # C: O(1)
    fn desktop(&self) -> Option<Arc<NtObject>> {
        self.left.clone().or_else(|| self.conn.owner().and_then(|o| desktop_of(&o)))
    }
}

/// Bound display connections, one per binder.
pub(crate) struct Registry<T> { entries: Spinlock<Vec<Entry<T>>, TaskList> }
impl<T: Connection> Registry<T> {
    /// # C: O(1)
    pub(crate) const fn new() -> Self { Self { entries: Spinlock::new(Vec::new()) } }

    /// Admit `conn` unless its binder already holds one. # C: O(connections)
    pub(crate) fn insert(&self, conn: Arc<T>, max: usize) -> Result<(), TransportError> {
        let owner = conn.owner().ok_or(TransportError::Disconnected)?;
        let mut entries = self.entries.lock();
        if entries.iter().any(|e| e.conn.belongs_to(&owner)) { return Err(TransportError::Busy); }
        if entries.len() >= max { return Err(TransportError::Full); }
        entries.try_reserve(1).map_err(|_| TransportError::NoMemory)?;
        entries.push(Entry { conn, left: None }); Ok(())
    }

    /// # C: O(connections)
    pub(crate) fn remove(&self, conn: &Arc<T>) { self.entries.lock().retain(|e| !Arc::ptr_eq(&e.conn, conn)); }

    /// The connection `group` bound itself, else the one serving the desktop
    /// it is attached to. A desktop no connection serves - or a process with
    /// no desktop - has no display: `NoDisplay`, the null display driver, the
    /// one place that decision is made. Each membership lock is taken on a
    /// snapshot, never under the registry lock.
    /// # C: O(connections)
    pub(crate) fn serving(&self, group: &Arc<ThreadGroup>) -> Result<Arc<T>, TransportError> {
        let snapshot = {
            let entries = self.entries.lock();
            // The binder is the first answer; taken without the snapshot
            // because it is every frame of every binder.
            if let Some(own) = entries.iter().find(|e| e.conn.belongs_to(group)) { return Ok(own.conn.clone()); }
            let mut snapshot = Vec::new();
            snapshot.try_reserve(entries.len()).map_err(|_| TransportError::NoMemory)?;
            snapshot.extend(entries.iter().cloned()); snapshot
        };
        let desktop = desktop_of(group).ok_or(TransportError::NoDisplay)?;
        snapshot.into_iter().find(|e| e.desktop().is_some_and(|d| Arc::ptr_eq(&d, &desktop)))
            .map(|e| e.conn).ok_or(TransportError::NoDisplay)
    }

    /// Canonical final detach of `group` from its default desktop. Its own
    /// connection passes to the desktop it leaves before it leaves, so a peer
    /// never observes the connection unattached. `retire` receives, already
    /// unregistered, a connection whose binder never attached and every
    /// connection serving a desktop whose last process this was.
    /// Answers the desktop `group` left, for the desktop close (`31fl§6`).
    /// # C: O(connections^2) worst case; # Ctx: process exit, no registry or membership lock
    pub(crate) fn detach(&self, group: &Arc<ThreadGroup>, mut retire: impl FnMut(Arc<T>)) -> Option<Arc<NtObject>> {
        let attached = desktop_of(group);
        if let Some(own) = self.entries.lock().iter_mut().find(|e| e.conn.belongs_to(group)) {
            if own.left.is_none() { own.left = attached; }
        }
        let left = group.nt_default_desktop.lock().detach();
        let retires = |e: &Entry<T>| match &e.left {
            None => e.conn.belongs_to(group),
            Some(d) => left.as_ref().is_some_and(|(l, last)| *last && Arc::ptr_eq(l, d)),
        };
        loop {
            let gone = { let mut entries = self.entries.lock();
                entries.iter().position(&retires).map(|i| entries.swap_remove(i).conn) };
            match gone { Some(conn) => retire(conn), None => break }
        }
        left.map(|(desktop, _)| desktop)
    }
}

/// Which process an inbound desktop record belongs to: the process holding
/// the named window when the delivering connection serves it, the binder when
/// no process holds it, and nobody when a process outside this connection's
/// desktop holds it or the binder has gone. # C: O(1) plus `serves`
pub(crate) fn event_target(owner: Option<Arc<ThreadGroup>>, holder: Option<Arc<ThreadGroup>>,
    serves: impl FnOnce(&Arc<ThreadGroup>) -> bool) -> Option<Arc<ThreadGroup>> {
    match holder {
        None => owner,
        Some(holder) if owner.as_ref().is_some_and(|o| Arc::ptr_eq(&holder, o)) || serves(&holder) => Some(holder),
        Some(_) => None,
    }
}
