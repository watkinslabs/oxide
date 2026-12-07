use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use namespace_identity::NamespaceRef;
use sync::RcuReadGuard;

use super::ThreadGroup;
use crate::pid::PidIdentity;
use crate::Task;

impl ThreadGroup {
    /// The process-wide signalfd readiness source. # C: O(1)
    pub fn signalfd_poll(&self) -> Arc<vfs::PollSubscribers> {
        Arc::clone(&self.signalfd_poll)
    }
    /// Accumulated resource use of every child this process reaped. # C: O(1)
    pub fn child_acct(&self) -> &super::child_acct::ChildAcct { &self.child_acct }
    /// This process's own aggregate accounting. # C: O(1)
    pub fn group_acct(&self) -> &super::group_acct::GroupAcct { &self.group_acct }
    /// Retain the canonical process-group identity. # C: O(1)
    pub fn pgrp(&self) -> Arc<PidIdentity> {
        let guard = sync::rcu_read_lock();
        Arc::clone(self.pgrp.read(&guard))
    }
    /// Replace the canonical process-group identity. # C: O(1)
    pub fn set_pgrp(&self, pgrp: Arc<PidIdentity>) { self.pgrp.update(|_| (pgrp, ())); }
    /// Read the process-group number inside an existing RCU section. # C: O(pid-namespace depth)
    pub(crate) fn pgrp_nr_in_or_tid(&self, namespace: &NamespaceRef, guard: &RcuReadGuard) -> u32 {
        self.pgrp.read(guard).nr_in_or_tid(namespace)
    }
    /// Retain the canonical session identity. # C: O(1)
    pub fn session(&self) -> Arc<PidIdentity> {
        let guard = sync::rcu_read_lock();
        Arc::clone(self.session.read(&guard))
    }
    /// Replace the canonical session identity. # C: O(1)
    pub fn set_session(&self, session: Arc<PidIdentity>) { self.session.update(|_| (session, ())); }
    /// Read the session number inside an existing RCU section. # C: O(pid-namespace depth)
    pub(crate) fn session_nr_in_or_tid(&self, namespace: &NamespaceRef, guard: &RcuReadGuard) -> u32 {
        self.session.read(guard).nr_in_or_tid(namespace)
    }
    /// Whether this process leads its session. # C: O(1)
    pub fn is_session_leader(&self) -> bool { self.session_leader.load(Ordering::Acquire) }
    /// Claim session leadership exactly once. # C: O(1)
    pub fn claim_session_leader(&self) -> bool { !self.session_leader.swap(true, Ordering::AcqRel) }
    /// Resolve the live group leader. # C: O(1)
    pub fn leader_task(&self) -> Option<Arc<Task>> { self.leader.task() }
    /// Retain the pinned group-leader PID identity. # C: O(1)
    pub fn leader_pid(&self) -> Arc<PidIdentity> { self.leader.clone() }
    /// Read the group-leader number without retaining its identity. # C: O(pid-namespace depth)
    pub fn leader_nr_in_or_tid(&self, namespace: &NamespaceRef) -> u32 {
        self.leader.nr_in_or_tid(namespace)
    }
    /// Whether this process reaps descendant orphans. # C: O(1)
    pub fn is_child_subreaper(&self) -> bool { self.is_child_subreaper.load(Ordering::Acquire) }
    /// Change descendant-orphan reaping. # C: O(1)
    pub fn set_child_subreaper(&self, on: bool) { self.is_child_subreaper.store(on, Ordering::Release); }
    /// Retain the controlling terminal. # C: O(1); # Lk: TaskList
    pub fn ctty(&self) -> Option<vfs::InodeRef> { self.ctty.lock().clone() }
    /// Read the controlling terminal inode number. # C: O(1); # Lk: TaskList
    pub fn ctty_ino(&self) -> Option<u64> { self.ctty.lock().as_ref().map(|i| i.ino()) }
    /// Replace the controlling terminal outside its final release. # C: O(1); # Lk: TaskList
    pub fn set_ctty(&self, tty: Option<vfs::InodeRef>) {
        let previous = core::mem::replace(&mut *self.ctty.lock(), tty);
        drop(previous);
    }
    /// Retain the foreground group saved at terminal hangup. # C: O(1)
    pub fn tty_old_pgrp(&self) -> Option<Arc<PidIdentity>> {
        self.tty_old_pgrp.lock().as_ref().map(Arc::clone)
    }
    /// Replace the foreground group saved at terminal hangup. # C: O(1)
    pub fn set_tty_old_pgrp(&self, pgrp: Option<Arc<PidIdentity>>) {
        *self.tty_old_pgrp.lock() = pgrp;
    }
    /// Commit one fully initialized clone-thread member. # C: O(1)
    pub fn commit_member(&self) { self.state.lock().live += 1; }
}
