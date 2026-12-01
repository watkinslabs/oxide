// Task parent-link accessors: spinlock-guarded `Weak<Task>`, safe for both
// a foreign writer (an exiting parent reparenting a live child from its own
// CPU) and a foreign/self reader racing that write (`docs/53` hollow-shell
// owner: sched).

use alloc::sync::{Arc, Weak};

use super::Task;

impl Task {
    /// Upgrade the parent link to a live `Arc<Task>`, or `None` if unset or
    /// the parent has since been dropped.
    /// # C: O(1); # Lk: TaskList (self, momentary)
    pub fn parent(&self) -> Option<Arc<Task>> {
        self.parent_arc.lock().as_ref().and_then(Weak::upgrade)
    }

    /// Thread number reported by a fork or exec event to this task's ptrace parent.
    /// # C: O(log N_tasks + namespace depth)
    pub fn ptrace_pid_message(&self, subject: &Task) -> u64 {
        use core::sync::atomic::Ordering;
        let tracer = self.traced_by.load(Ordering::Acquire);
        // An untraced task in the initial namespace has its single visible
        // thread number in every possible parent's view.
        if tracer == 0 && self.namespace_owner(namespace_identity::NamespaceKind::Pid)
            .is_none_or(|ns| ns.is_initial()) && core::ptr::eq(self, subject)
        {
            let tid = self.security.vtid.load(Ordering::Acquire);
            return u64::from(if tid == 0 { self.tid } else { tid });
        }
        let parent = if tracer != 0 { crate::registry::lookup(tracer) } else { None };
        parent.or_else(|| self.parent()).map_or(0, |p| {
            u64::from(crate::registry::tid_nr_seen_by(subject, &p))
        })
    }

    /// Clone the raw `Weak<Task>` (not upgraded) — for CLONE_PARENT
    /// inheritance, which copies the caller's own parent link verbatim.
    /// # C: O(1); # Lk: TaskList (self, momentary)
    pub fn parent_weak(&self) -> Option<Weak<Task>> {
        self.parent_arc.lock().clone()
    }

    /// Replace the parent link. Used by fork (unpublished child, safe by
    /// construction) and by an exiting parent reparenting its live/zombie
    /// children to init (`sched/src/live/zombies/reparent.rs`) — the
    /// latter is a genuine cross-task write, which is exactly why this
    /// field is lock-protected rather than a raw `UnsafeCell`.
    /// # C: O(1); # Lk: TaskList (target task, momentary)
    pub fn set_parent_weak(&self, w: Option<Weak<Task>>) {
        *self.parent_arc.lock() = w;
    }
}
